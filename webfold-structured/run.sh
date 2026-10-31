#!/usr/bin/env bash
# spbench entry point. The maintained harness and results live in webfold-bench.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ ${1:-} == doctor ]]; then
  for repo in html-extractor calamine anydoc multi-turn-company-search factual-lookup-company-news-search company-funding benchmark-devdex; do
    case "$repo" in
      html-extractor|anydoc|calamine) status=measured ;;
      *) status=adapter-or-public-corpus-needed ;;
    esac
    if [[ -d "/tmp/webfold-upstreams/$repo/.git" ]]; then
      printf '%s %s %s\n' "$repo" "$status" "$(git -C "/tmp/webfold-upstreams/$repo" rev-parse HEAD)"
    else
      printf '%s %s missing-checkout\n' "$repo" "$status"
    fi
  done
  exit 0
fi
if [[ ${1:-} == document ]]; then
  shift
  exec cargo run --release --manifest-path "$here/../../webfold-bench/bench/document-h2h/Cargo.toml" -- "$@"
fi
if [[ ${1:-} == ocr ]]; then
  shift
  exec cargo run --release --manifest-path "$here/../../webfold-bench/bench/ocr-vs-incumbents/Cargo.toml" -- "$@"
fi
if [[ ${1:-} == calamine ]]; then
  shift
  exec cargo run --release --manifest-path "$here/../../webfold-bench/bench/calamine-h2h/Cargo.toml" -- "$@"
fi
exec cargo run --release --manifest-path "$here/../../webfold-bench/bench/structured-h2h/Cargo.toml" -- "$@"
