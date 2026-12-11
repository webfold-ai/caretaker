#!/usr/bin/env bash
# Run caretaker-ml's tests in a workspace of the three crates it needs.
#
# `cargo test -p caretaker-ml` in the root workspace still resolves every member,
# and caretaker-runner names private roadrunner git sources a hosted runner has no
# credential for: resolution fails before anything is built, so caretaker-ml has
# never run in CI. This script writes a workspace whose only members are
# caretaker-ml and its two path dependencies, carrying the root manifest's
# [workspace.package], [workspace.dependencies], [workspace.lints] and [patch] so
# the crates inherit exactly what they do in the real tree, then runs the crate's
# full test surface (unit tests, tests/wiring.rs, doctests) there.
#
# The crates are copied unchanged; nothing in them is rewritten.
#
#   scripts/check-ml-gate.sh [WORKDIR]      (default: target/ml-gate)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/target"
work="${1:-$(mktemp -d "$root/target/ml-gate.XXXXXX")}"

python3 - "$root" "$work" <<'PY'
import pathlib, re, shutil, sys

root = pathlib.Path(sys.argv[1])
work = pathlib.Path(sys.argv[2])
members = ["caretaker-domain", "caretaker-evidence", "caretaker-ml"]

work.mkdir(parents=True, exist_ok=True)
for name in members:
    shutil.copytree(root / name, work / name, dirs_exist_ok=True, ignore=shutil.ignore_patterns("target"))

manifest = (root / "Cargo.toml").read_text()
members_line = "members = [\n" + "".join(f'    "{m}",\n' for m in members) + "]"
manifest, n = re.subn(r"^members = \[[^\]]*\]", members_line, manifest, count=1, flags=re.M | re.S)
if n != 1:
    sys.exit("could not find the members list in the root Cargo.toml")
(work / "Cargo.toml").write_text(manifest)
print(f"wrote {work / 'Cargo.toml'} with members {members}")
PY

cd "$work"
cargo test -p caretaker-ml
