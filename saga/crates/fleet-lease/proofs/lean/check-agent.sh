#!/usr/bin/env bash
# Run with bash from a checkout. The committed Lake manifest stays untouched.
set -euo pipefail
cd "$(dirname "$0")"
backend=$(realpath -e "${AENEAS_LEAN_PATH:?set AENEAS_LEAN_PATH to the pinned backends/lean directory}")
[[ -f $backend/lakefile.lean && -d $backend/.lake/packages ]] || { echo 'Missing built Lean backend' >&2; exit 1; }
rev=$(git -C "$backend" rev-parse HEAD)
[[ $rev == 44601605* ]] || { echo "Expected Aeneas 44601605, got $rev" >&2; exit 1; }
[[ $(<lean-toolchain) == "$(<"$backend/lean-toolchain")" ]] || { echo 'Lean version mismatch' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -- *.lean lean-toolchain lake-manifest.json "$tmp/"
cd "$tmp"
export AENEAS_LEAN_PATH="$backend" LEAN_NUM_THREADS=1 MALLOC_ARENA_MAX=1
python3 - <<'PY'
import json, os, pathlib
p = pathlib.Path('lake-manifest.json')
d = json.loads(p.read_text())
a, = [x for x in d['packages'] if x['name'] == 'aeneas' and x['type'] == 'path']
a['dir'] = os.environ['AENEAS_LEAN_PATH']
d['packagesDir'] = a['dir'] + '/.lake/packages'
p.write_text(json.dumps(d))
PY
"${APEIRON_HOME:?set APEIRON_HOME to a checkout with tools/ci-memory.sh}/tools/ci-memory.sh" lake build
