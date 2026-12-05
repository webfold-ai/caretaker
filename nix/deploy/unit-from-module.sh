#!/bin/sh
# Render the systemd unit the repo module (nix/module.nix) defines, for a host that is not NixOS.
# usage: unit-from-module.sh > /etc/systemd/system/webfold-freighter.service   (needs nix, jq)
# The unit text is derived from `nix eval` of the module, not hand-copied; ExecStart points at the store path.
set -eu
NIX=${NIX:-nix}
HERE=$(cd "$(dirname "$0")" && pwd)
FLAKE_REF=${FLAKE_REF:-"git+file://$(git -C "$HERE" rev-parse --show-toplevel)?dir=nix/deploy"}
$NIX eval --impure --json "$FLAKE_REF#lib.unitDefinition" |
  jq -r '"[Unit]\nDescription=\(.description)\nWants=\(.wants|join(" "))\nAfter=\(.after|join(" "))\nRequires=\(.requires|join(" "))\n\n[Service]\n" + (.serviceConfig|to_entries|map("\(.key)=\(.value)")|join("\n")) + "\n\n[Install]\nWantedBy=\(.wantedBy|join(" "))\n"'
