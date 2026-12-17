# The GitHub installation-token slot

Status: design note for Orca item 613 (the 611 GitHub gap). The code in
`caretaker-forge-github` and `caretakerctl` implements this note; the
independent review is requested on the pull request.

## Why

The 611 lane measured that the organisation's GitHub App credential already
lives in caretakerd's process environment
(`CARETAKER_GITHUB_APP_ID`, `CARETAKER_GITHUB_INSTALLATION_ID`,
`CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM`), but caretaker exposed no command to
mint an installation token and no managed slot a third-party console could
read one from. The owner ruled (611, 0220Z): no device sign-in and no new
pasted token; the console consumes a token that this path mints. This note is
that path.

## CLI surface

`caretakerctl` is caretaker's operator CLI, so the seam is a subcommand there:

```
caretakerctl token mint    --console <name> --slot <path> [--uid-gid U:G] [--base-url URL]
caretakerctl token refresh --console <name> --slot <path> [--uid-gid U:G] [--base-url URL]
                           [--interval-secs N] [--max-refreshes N] [--once]
caretakerctl token check   --slot <path> [--uid-gid U:G]
```

* `--console` is a label only (validated `[a-z0-9][a-z0-9-]{0,31}`). It is
  recorded in the receipt and the log; it never selects a credential.
* `--slot` is the absolute slot path.
* `--uid-gid` is the owner the slot is written for; it defaults to the
  effective uid and gid of the process. On the caretaker host the refresh
  unit runs as root and passes the guest's `1000:1000`.
* `--base-url` overrides the API base for GitHub Enterprise Server; it
  defaults to `CARETAKER_GITHUB_BASE_URL`, then `https://api.github.com`.
* `mint` mints once and writes. `refresh` mints on a schedule (or once with
  `--once`) and is what a systemd timer or a long-running unit runs.
  `check` reads the slot back and verifies it without minting.

A successful command prints one JSON receipt (path, console, uid:gid, mode,
sha256 digest, byte length, expiry). It never prints the token.

## The slot contract

| Property | Contract |
|---|---|
| Path | absolute, in an existing directory; the directory is never created implicitly and never followed through a symlink |
| Regular file | never a symlink, never a device, never a directory |
| Mode | exactly `0400` (`r--------`) |
| Owner | the requested `uid:gid` (default: the process's effective uid:gid) |
| Content | the installation token, UTF-8, one trailing `\n`, no other fields |
| Write | atomic: temp file in the same directory, mode 0400 and owner set before the write is published, `fsync`, `rename`, `fsync` of the directory |
| Digest | SHA-256 over the exact bytes; verified by reading the temp file back before the rename and the slot after it |
| Failure | any refusal leaves the previous slot byte-identical; a temp file is removed |

The slot carries only the token. Expiry is known to the process that minted
it and is not needed by the reader; a reader that needs metadata can ask
GitHub (`GET /installation/repositories`) or run `caretakerctl token check`.

## Refresh policy

GitHub installation tokens live for one hour. The provider already refreshes
its in-memory copy five minutes before expiry; the slot has the same margin:

* a token with less than 15 minutes left is **never** written;
* `refresh` writes a fresh token every `--interval-secs` (default `1800`,
  i.e. half the lifetime), so a reader always sees a token with at least
  ~30 minutes left even if one refresh is missed;
* the loop is bounded by `--max-refreshes` when given (default: unbounded;
  `--once` is `--max-refreshes 1`);
* a mint failure does not overwrite the slot. A revoked installation
  (`401`, `403`, `404` from GitHub) is a terminal refusal: the process exits
  non-zero with a typed error and the supervisor's alerting owns it. A
  transient failure (network, `5xx`) also exits non-zero; the supervisor
  restarts the unit and the reader keeps the last good token until then.

The deployment form on the caretaker host is a unit with the same
`CARETAKER_GITHUB_*` environment as caretakerd and a timer at half the token
lifetime. `caretakerctl token refresh --once` fits a timer;
`caretakerctl token refresh` fits a long-running unit. Either way the slot is
refreshed by the platform, not by the console.

## Credential-store binding

The only credential input is the process environment that caretakerd already
uses:

| Variable | Required | Meaning |
|---|---|---|
| `CARETAKER_GITHUB_APP_ID` | yes | the App's numeric id |
| `CARETAKER_GITHUB_INSTALLATION_ID` | yes | the installation id |
| `CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM` | yes | the App's RSA private key (PEM) |
| `CARETAKER_GITHUB_BASE_URL` | no | API base (GHES); default `https://api.github.com` |

The private key is never a command-line argument, never read from a file by
this command, never logged, and never written to the slot. A Debug print of
the credential or of a minted token redacts it. A static
`CARETAKER_GITHUB_TOKEN` is not accepted: this seam mints from the App, and
setting both is refused, exactly as caretakerd refuses it.

## Refusal rules

| Condition | Result |
|---|---|
| any of the three App variables missing | typed `MissingCredential(variable)`; nothing written |
| installation id not a number | typed `InvalidInstallationId` |
| static token and App credentials both set | typed `AmbiguousCredential` |
| GitHub answers `401`/`403`/`404` (revoked, suspended, uninstalled) | typed `InstallationUnavailable(status)`; slot untouched |
| GitHub answers `5xx` or the network fails | typed provider/transport error; slot untouched |
| GitHub returns an empty token or one expiring in < 15 min | `NearExpiry`/`MalformedBody`; slot untouched |
| slot path is relative, the parent is missing or a symlink | typed `UnsafeSlot` |
| existing slot is a symlink or not a regular file | typed `UnsafeSlot` |
| existing slot is owned by a uid other than the target | typed `UnsafeSlot` |
| requested `uid:gid` differs from the process's and the process is not root | typed `OwnerUnsupported` |
| read-back digest differs | typed `DigestMismatch`; the previous slot is restored by not renaming, or reported after the rename |
| `check` finds a wrong mode, owner, empty content or a digest mismatch | typed error, non-zero exit |

## What this does not do

* It does not change the App's permissions, installation scope or the
  console's own authorisation. The token can do exactly what the App
  installation can do.
* It does not read, rotate or store the App private key.
* It does not wire the 0security console: item 611's lane consumes the slot
  once this seam is configured.
* It does not add a daemon HTTP endpoint. The refresh is a supervised
  process with the daemon's environment; an admin-API mint can be a later,
  separately reviewed change.

## Tests

No real credential is used. `caretaker-forge-github`'s tests generate a
throwaway RSA key at test time and run a local fixture HTTP server that
answers the installation-token exchange like GitHub; the slot tests use
`tempfile` directories and the process's own uid:gid. Negative controls:
a symlinked slot, a near-expiry token, an empty token, a missing credential,
a revoked installation, and a wrong-mode read-back.
