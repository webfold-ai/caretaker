# Practice: running the Nix gates on the build box, and where verification tooling lives

Written 2026-11-22 from dated working notes plus checks made that day. Labels: "checked 2026-11-22" was verified by the
command given; "as of <date>" is from a dated note and is NOT re-verified.

## Gates do not depend on a hosted service

The flake defines each gate (fmt, clippy, test, doc, deny, audit) as its own derivation (`nix/README.md`). Running them is
the verification: `nix flake check`, or one gate with `nix build .#checks.<system>.<gate>`, at the PR head AND at its base.
A hosted CI service's status is neither the gate nor evidence about the code; report which gate ran and its real output.

## Doing it on the box

- Host: the build box `10.0.63.10`. Checked 2026-11-22: Nix 2.35.6 at `/nix/var/nix/profiles/default/bin/nix`; its config
  has `experimental-features = fetch-tree flakes nix-command`, `sandbox = true`, `trusted-users = root ctown-admin`, and
  `sandbox-fallback = true`. The last one is a finding: `nix/README.md` says the decision record forbids
  `sandbox-fallback = true` on builders. Say so in any report that relies on the box as a builder.
- Run through `~/.claude/bin/box-run <dir> -- ...`, which mirrors ONE directory to the box. Put the Nix directory on `PATH`
  inside the command (`env PATH=/nix/var/nix/profiles/default/bin:/usr/bin:/bin ...`). The mirror has no `.git`, so when the
  flake reads `self` run `git init && git add -A && git commit` inside the script first, otherwise `nix flake check`
  sees a partial tree. Only git-tracked files are visible to Nix.
- Pass environment as `env VAR=val`; `box-run` flattens its command with `$*`, so `sh -c 'export X=1; ...'` silently drops
  the export. Never pipe a gate through `tail` or `grep` and trust the exit code. One gate per line printing
  `GATE <name> exit=<n>` is a readable script shape.
- `box-run` refuses to start below 12 GB free. Checked 2026-11-22: the box root disk was 98% used with 17 GB free; delete only
  your own mirror and target under `/home/ctown-admin/factory`.
- Last known good (as of 2026-11-15, not re-run today): `nix flake check` on this repository's fixture (audit, deny, fmt,
  clippy, doc, test) passed on Nix 2.35.6 at main 8ddb188. That closes the "anything on Nix 2.34.5 or later" item under
  "Not verified" in `nix/README.md`, which still says it is unverified; the README's Status section has not been updated.
  Re-run it before relying on this.

## Where verification tooling lives (do not rebuild it elsewhere)

Completion-claim, verification, evidence, gate and audit tooling is caretaker's: `caretakerctl verify --profile ...` runs
fmt, check, test, clippy, audit and deny as signed evidence rows (crates `caretaker-verification`, `caretaker-evidence`,
`caretaker-policy`, present at head: checked), and the Pins, BaseFresh and NoRegression gates cannot be waived
(`AGENTS.md`, "Verification"). Before writing any script, Python or shell that checks a claim, a branch, a clean tree or a
gate result, look here first. In October 2026 a Python claim checker was written and then deleted for exactly that reason.
Checks that were NOT in caretaker on 2026-10-05 and belong here as Rust verification steps if wanted: the branch tip equals
the claimed sha, the working tree is clean, every commit carries a board-task trailer (BaseFresh has since covered "base is
an ancestor of HEAD").

Merge gate commands: see the table in `AGENTS.md`. Compare against the latest base before you start (`git fetch`, then
the origin default branch against `gh api repos/webfold-ai/caretaker/commits/main --jq .sha`), and keep one commit per git
source in `Cargo.lock`.
