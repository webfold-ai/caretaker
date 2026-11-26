#!/usr/bin/env bash
# Fail when caretaker's surface has a part that docs/FEATURES.md does not name.
#
# The map is the only place that says what runs what, and it has already been wrong once: the release
# pipeline is a box script, not a workflow, and two of its three binaries live in `caretaker-datasource`.
# A page nobody updates is a page that lies, so this check makes an unmentioned part a failure:
#
#   scripts/check-features-map.sh [ROOT]
#
# Binaries come from `cargo metadata`, which is authoritative — several are `src/bin/*.rs` of a package
# whose name does not mention them. Scripts and pages come from the tree.
set -uo pipefail
root="${1:-.}"
root="$(cd "$root" && pwd)" || { echo "no such directory: $1" >&2; exit 1; }
map="$root/docs/FEATURES.md"
[ -f "$map" ] || { echo "FAIL: $map does not exist"; exit 1; }

missing=0
check() { # <kind> <name>
  if ! grep -qF -- "$2" "$map"; then
    echo "  MISSING from docs/FEATURES.md ($1): $2"
    missing=1
  fi
}

# Binaries: `cargo metadata` lists every target, including one package's several bins.
if command -v python3 >/dev/null 2>&1; then
  bins="$(cargo metadata --no-deps --format-version 1 --manifest-path "$root/Cargo.toml" 2>/dev/null |
    python3 -c '
import json, sys
try:
    meta = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for pkg in meta["packages"]:
    for target in pkg["targets"]:
        if "bin" in target["kind"]:
            print(target["name"])
')" || { echo "FAIL: could not read cargo metadata"; exit 1; }
  for bin in $bins; do check binary "$bin"; done
else
  echo "  note: python3 absent, binaries not checked"
fi

for s in "$root"/scripts/*.sh; do
  [ -e "$s" ] || continue
  name="$(basename "$s")"
  check script "$name"
done

for d in "$root"/docs/*.md "$root"/docs/practices/*.md; do
  [ -e "$d" ] || continue
  name="$(basename "$d")"
  [ "$name" = "FEATURES.md" ] && continue
  check page "$name"
done

if [ "$missing" -ne 0 ]; then
  echo "FAIL: docs/FEATURES.md is missing entries above. Add them there: it is the map that says what"
  echo "      runs what, and every other page is a detail of one of its rows."
  exit 1
fi
echo "ok: docs/FEATURES.md names every binary, script and page"
