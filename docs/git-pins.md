# Keeping git dependency pins current, and versioning every change

The fleet's crates depend on each other through `git = "..."` dependencies pinned to a `rev`, a
`tag` or a `branch`. Cargo resolves those but never moves them, and caretaker did not either:
`GitRefDatasource` returned an empty set. A pin written once stayed at that commit until someone
edited it by hand, so pins drifted behind the repositories they name, and a pin to a work branch,
a deleted branch, or a repository that had moved kept "working" until it stopped.

Two tools close that, and one script chains them.

The fleet-wide pass that applied this rule in December 2026 - every rung, its gate counts and
every refusal verbatim - is recorded in [tag-ladder-2026-12.md](tag-ladder-2026-12.md).

## What a pin should say

A `rev` is the form that neither floats nor moves, so it is the one to reach for last:

| pin | when | what moves it |
|---|---|---|
| `tag = "vX.Y.Z"` | the repository releases | `caretaker-pins`, to the newest stable semver tag in the same namespace; a stable pin is never downgraded |
| `branch = "main"` | a dependency **outside the first-party orgs** does not release yet | nothing, by default — it floats, and `Cargo.lock` holds the commit, so `--locked` builds are reproducible. `caretaker-pins` reports it `Floating`. **With `--prefer-tags`** it is promoted to the newest stable tag that names the *same commit*, which is how a fleet leaves branch pins behind once releases start landing. A **first-party** dependency may not be pinned by a branch at all — see [the first-party basis](#the-first-party-basis-item-772) below |
| `rev = "<sha>"` | a deliberate, temporary exception, with the reason beside it | a person, or a fleet pass. **With `--prefer-tags`** it is promoted to the release tag at its tip, or to `branch = "<default>"` when no release is there — so `--prefer-tags` is how a fleet leaves `rev` pins behind |

Measured, 2026-11-25: ten of twelve fleet crates had never been tagged, every consumer held a
`rev = "<sha>"`, and a one-line fix in `wirefold` became six hand-moves — `iotadb-server`, `modelfold`,
`servelet-client`, `servelet-core`, `servelet-router` at `28d87579`, `talon` at `ba9a7128`. Neither a
tag nor `branch = "main"` would have needed any of them.

A change of pin kind is made across the fleet in one pass, never one repository at a time: a `rev`
source and a `branch` source of the same repository are two sources to Cargo, which compiles the crate
twice (see “One copy of every git source” below).

## The first-party basis (item 772)

An organization decides what a pin may say (`caretaker-datasource/src/pins.rs`, module `orgs`):

- **first-party** — `github.com/webfold-ai/*` and `github.com/Tasmanian-Cloud/*`: the fleet's own code.
  A first-party dependency is releasable only when pinned by `tag`. Pinned by `rev`, by `branch`, or by
  no ref at all, it is `Verdict::UnreleasedBasis` — including a `rev` at the remote tip (previously
  `Current`, which is how a tag came to be cut on a rev-pinned main), a live branch (previously
  `Floating`), a ref-less pin (the default branch by another spelling, also previously `Floating`), and
  a `rev` or `branch` against a remote that offers no HEAD (an empty repository is an answer, not an
  exemption). The verdict survives `--exclude`, judged without the remote, like the retired-org verdict.
  One exception keeps the fixer working: a `Stale` that already names a release tag stands, because
  adopting that release **is** the fix (`--prefer-tags`).
- **retired** — `github.com/Ptyktos/*`, the archived pre-webfold basis the 2026-12 tag ladder migrated
  off (retired by policy — the organization still resolves on GitHub; the renames that emptied it are in
  `CHANGELOG.md`, `59197bd` and `4b7f923`): `Verdict::RetiredOrg` whatever the ref, even under
  `--exclude`, and the remote is never contacted. The audit also reads the lockfiles: a git source a
  lockfile resolves under a retired org is `RetiredSource` — named by lockfile and dependents — even
  when no manifest here pins it (a transitive dependency's own pin; caretaker's own lock builds
  `relayfold` from `Ptyktos` through `transport`). `deny.toml` no longer allows that URL, so
  `cargo deny check sources` trips until the dependency is released off the retired org.
- **other** — every third-party pin keeps the policy it always had; a `rev` there is still allowed.

`caretaker-pins check` exits `8` when either basis verdict is present — a manifest pin or a lockfile
source under a retired org — before the stale/unreachable/
duplicate codes, because a tree with a broken basis is not releasable whatever else is wrong, and each
row prints its fix: the release at the dependency's tip to adopt via `caretaker-pins apply --prefer-tags
--update-lock`, or "release this repository first" when the tip has none. The Pins gate fails on both
verdicts and on the lockfile sources. `caretakers-bump plan` and `apply` refuse the release naming every
offending manifest line and
the fix, with no override flag (the owner's order, 2026-12-22). `scripts/audit-fleet-basis.sh` measures
the whole fleet read-only over the GitHub API; it reads its org lists from `pins.rs`, not restated, and
fails its self-check rather than report a fleet it cannot classify.

## `caretaker-pins`

```text
caretaker-pins check [--root DIR|Cargo.toml]... [--prefer-tags] [--exclude NAME]... [--json]
caretaker-pins apply [same]  [--update-lock] [--commit]
```

`caretaker-pins package [--root DIR|Cargo.toml]` prints the manifest's `[package].name`, read with a TOML
parser (exit 1 for a virtual workspace root, which has none).

`check` lists every git pin under the roots and what it should become. It exits `1` when any pin is
stale, `2` when nothing is stale but a remote could not be read, `0` otherwise. `apply` rewrites the
manifests keeping their comments and layout. `--update-lock` runs `cargo update -p <crate> --precise
<commit>` for each bumped crate, the only resolver call `AGENTS.md` allows. `--commit` commits as
`fix(deps): bump a, b to latest` with `git commit --only`, so the commit holds the manifests and the
workspace's lockfile and nothing else, and it refuses to run at all when the index has staged changes.
Paths are made absolute first, so it works from any directory and for workspace members.

| Pin | Becomes |
|---|---|
| `rev` | the tip of the remote's default branch; with `--prefer-tags`, its newest semver tag when one sits on that tip |
| `tag` (a semver) | the newest stable semver tag **in the same tag namespace** (`foo-v1.0.0` is only offered `foo-v…` tags, never another package's release) when newer (a pre-release pin may move to a newer pre-release; a stable pin never downgrades) |
| `branch` that looks like a work branch (`claude/…`, `ccr-…`, `wip/…`, `tmp/…`, `dependabot/…`, `renovate/…`) or no longer exists | the default branch |
| any other `branch`, or no ref | unchanged: it floats and `Cargo.lock` holds the commit — unless it is first-party, where any of `rev`, `branch` or no ref is `UNRELEASED` (above) |

`--exclude NAME` is applied before any lookup, so an excluded dependency's remote is never contacted.
Two verdicts survive the skip and are judged without that contact, because hiding them is how releases
ended up on bases they may not sit on: the retired organization and the first-party basis (a first-party
`rev`/`branch`/no-ref pin under `--exclude` is `UNRELEASED`, never a `skipped` row). A
remote that cannot be read (not found, no access, moved) is reported `UNREACHABLE` and left alone; it is
never guessed at. It resolves with `git ls-remote`, so it uses whatever credentials and
`url.<base>.insteadOf` rewrites git is already configured with, and never prompts.

## One copy of every git source

Two copies of one git crate in a graph (`Table<K, V>` from one is not the `Table<K, V>` of the other, and
the Nix build layer maps each URL to a single input) is the failure that bumping pins one by one causes.
So the tool reads the lockfile and keeps a single copy:

- A pin that another **git** crate in the graph also pins is not bumped on its own. If that crate pins one
  different commit, this pin is **aligned** to it (even when the remote's tip is newer). If they already
  agree, a bump is **held** until the other crate moves first.
- `check` reports every git source the lockfile resolves at more than one commit as `DUPLICATE` and exits
  `4` when that is the only problem.
- A lockfile that does not contain the pin's commit (a manifest edited by hand) is not trusted: the pin is
  held until the lock is refreshed.
- `--commit` implies `--update-lock`, and a failed refresh aborts the commit: a commit whose `Cargo.toml`
  and `Cargo.lock` disagree is worse than none. When the lockfile already holds two copies,
  `cargo update -p <crate>` is ambiguous, so the tool retries with the fully qualified spec Cargo lists.

## Every dependency change is a release

`caretakers-bump` turns conventional commits into a semver bump, a changelog entry and a tag. Two
things were wrong with it for this purpose and are fixed:

- **A dependency bump was not a release.** `chore(deps)` and `build(deps)` mapped to "no bump", so a
  repo that only moved its pins never got a new version and its dependents had nothing to follow.
  They are now a patch release (`ci(deps)`, `docs(deps)` and plain `chore:` still are not, since they
  change nothing the crate builds against). `caretaker-pins --commit` writes `fix(deps)`, which is a
  patch either way.
- **It re-counted the whole history.** The default range was all of `HEAD` even though the latest tag
  was read, so one old `feat:` made every later run a minor bump and no run was idempotent. The
  default range is now everything since the latest tag.

Tags are still GPG-signed by default. `--no-sign` (or `CARETAKERS_BUMP_NO_SIGN=1`) makes an unsigned
annotated tag, and only when asked.

## Running it

```sh
scripts/fleet-update.sh [--push] [--prefer-tags] REPO...
```

Per repository: update stale pins and commit them, then release if there is anything releasable.
A repository with uncommitted changes is skipped, never modified. Run it from whatever schedules
the fleet (cron, CI, `caretakerd`). `scripts/test-fleet-update.sh` is the end-to-end check on
throwaway repositories.

## What is and is not done

- Tested: the datasource and pin logic (unit tests, and end-to-end against real git repositories),
  the release-range and dependency-commit fixes, and the whole chain on throwaway repositories.
- A `rev` is compared by prefix against the remote tip. A `rev` that is not at the tip is reported
  stale without checking that it is an ancestor of it, which needs a clone. Put a pin that must stay
  where it is in `--exclude`.
- Not wired: nothing invokes `fleet-update.sh` on a schedule yet. `caretakerctl verify` runs the check as
  its `Pins` gate (see the last section); `caretakerctl` has no standalone `pins` subcommand.
- Several fleet repositories need `cargo update` credentials to refresh `Cargo.lock`; where that
  fails `--update-lock` warns and leaves the lockfile for the next build.

## `caretaker-pins sync` — locks and flake inputs follow the graph

```text
caretaker-pins sync [--root DIR] [--apply] [--commit]     exit 1 when out of sync (report mode)
```

* A `branch =` (or ref-less) git dependency is not pinned by its manifest; `Cargo.lock` is the only thing
  that fixes what builds, and it goes stale as the branch moves. `sync` moves the locked commit to the
  branch tip with `cargo update -p … --precise <tip>`.
* A `flake.nix` input pinned by `rev=` must name the commit `Cargo.lock` builds, or the Nix build and the
  Cargo build are different programs. `sync` rewrites the `rev=` of every input that matches a locked git
  source (a source locked at two commits is left alone) and runs `nix flake lock`.
* `--commit` makes one `build(deps): …` commit (a patch release under `caretakers-bump`).

## `caretakerctl verify` — the pin gate cannot be waived

`caretakerctl verify` (profiles `fast` and `standard`) runs three gates from `caretaker-verification`.
They exist because agents repeatedly developed against outdated pins and bases, ended up with two copies of
one git crate in a graph, and, when a bump broke tests, handed the decision back instead of fixing it.
None has a waiver flag, an allow-list or a `--skip`.

| Gate | Runs | Exit/evidence semantics |
|---|---|---|
| `Pins` (first) | the library behind `caretaker-pins check` (`pins::audit_tree`: `scan_tree`, `resolve`, `reconcile_with_lock`, `read_lock`, `duplicate_git_sources`) over the workdir, plus `<workdir>/Cargo.lock` | `Failed` when any pin is stale (exit `1` of `check`), a remote is unreachable (`2`), or one git source resolves at more than one commit (`4`). An unreadable manifest or lockfile (`3`) is also `Failed`. The summary names each pin and source and prints `caretaker-pins apply --update-lock`. A *held* pin does not fail (it cannot move before another crate does); it is listed. |
| `BaseFresh` (second) | `git fetch --quiet origin`, then `git merge-base --is-ancestor <base> HEAD` | `Failed` unless the base tip is an ancestor of `HEAD`. The base is `$CARETAKER_BASE`, else `refs/remotes/origin/HEAD`, else `origin/main`, else `origin/master`; a named base that does not exist is an error, never a fallback. The summary gives the commits-behind count and `git rebase <base>`. No `origin`, no network, no base ref: `Failed`. |
| `NoRegression` (last of `standard`) | the test command (default `cargo test --workspace --all-features --no-fail-fast`) at the merge-base commit, in a worktree under `.caretaker/base-worktree`, and at `HEAD` | `Failed` when a test that passed at the base fails, is ignored or is removed at `HEAD`, when a new test fails, when `HEAD` does not compile, or when the output cannot be reconciled with libtest's own totals (`--quiet`). Tests that already failed at the base and still do are listed, not blamed. Base equal to `HEAD` with a clean tree passes and says `VACUOUS`. |

A profile command that has no driver in the running build (`Other`) is `Failed` with `not run: …`; it is
no longer skipped. `caretakerctl verify` exits non-zero for any evidence that is not a pass (failed,
timed out, infrastructure error), and `--timeout-secs` (default 3600) bounds each cargo run.

Not covered: a floating `branch =` pin whose `Cargo.lock` commit is behind the branch tip is `caretaker-pins
sync`'s concern, and the `Pins` gate does not check it. A `rev` is still compared by prefix against the
remote tip, as above.
