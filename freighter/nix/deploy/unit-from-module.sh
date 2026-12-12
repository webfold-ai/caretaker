#!/bin/sh
# Render the systemd unit the repo module (nix/module.nix) defines, for a host that is not NixOS.
# usage: unit-from-module.sh > webfold-freighter.service          (needs nix and jq)
# Only scalar unit options are rendered. The script FAILS if the module ever defines a non-scalar value or an attribute this script
# does not render (environment, path, script, ...), so an option can never be silently dropped.
set -eu
NIX=${FREIGHTER_NIX_WRAPPER:-nix}
HERE=$(cd "$(dirname "$0")" && pwd)
REF=${FLAKE_REF:-"git+file://$(git -C "$HERE" rev-parse --show-toplevel)?dir=nix/deploy"}
$NIX eval --impure --json "$REF#lib.unitDefinition" | jq -r '
  def scalar($where): if (type == "string" or type == "number" or type == "boolean") then tostring else error("non-scalar or null value at \($where)") end;
  def lst($k): if has($k) then .[$k] | if type == "array" and all(type == "string") then join(" ") else error("\($k) must be an array of strings") end else error("missing \($k)") end;
  (["description","wants","after","requires","wantedBy","serviceConfig"]) as $known
  | (keys - $known) as $extra
  | if ($extra | length) > 0 then error("unit attributes this script does not render: \($extra | join(", "))") else . end
  | "[Unit]\nDescription=\(.description | scalar("description"))\nWants=\(lst("wants"))\nAfter=\(lst("after"))\nRequires=\(lst("requires"))\n\n[Service]\n"
    + (.serviceConfig | to_entries | map(. as $e | "\($e.key)=\($e.value | scalar("serviceConfig." + $e.key))") | join("\n"))
    + "\n\n[Install]\nWantedBy=\(lst("wantedBy"))\n"'
