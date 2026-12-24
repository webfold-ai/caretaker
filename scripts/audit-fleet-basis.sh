#!/usr/bin/env bash
# Audit the first-party dependency basis of the whole fleet, read-only, over the GitHub API.
#
#   scripts/audit-fleet-basis.sh            # both orgs, a markdown table on stdout
#   GH_ORGS="webfold-ai" scripts/audit-fleet-basis.sh
#
# For every repository of every first-party organization (webfold-ai, Tasmanian-Cloud) at its
# default branch, one row: the default branch, whether release tags exist (and how many), whether
# Cargo.lock is tracked, the first-party pin lines by crate and kind (rev / tag / branch / none)
# across every Cargo.toml in the tree, and every git URL under a retired organization.
#
# It only reads: org repo listings, repo tags, repo trees, and manifest contents at the default
# branch. Nothing is written anywhere, nothing is cloned, and it needs only a credential that can
# read the two orgs (`gh` authenticated, or GITHUB_TOKEN in the environment).
#
# The manifest scan is line-oriented — this is an audit over API responses, not a build. It reads
# the shapes Cargo manifests actually use: inline tables (`dep = { git = "...", rev = "..." }`),
# per-dependency table headers (`[dependencies.dep]` with the git URL and ref inside), and
# multi-line inline tables, attributing a ref key that sits on a later line to the dependency its
# block names. A pin whose ref key never appears in its block is reported as `none`, never guessed.
# Git URLs are read in double quotes only (the one form this fleet's manifests use).
#
# The org lists are read from the one place that enforces them
# (`caretaker-datasource/src/pins.rs`, module `orgs`) — not restated here; this script is the
# fleet-wide read-only measurement of the same rule. Exit status is non-zero when any repository
# could not be read, or when the scanner fails its self-check.
set -uo pipefail

PINS_RS="${CARETAKER_PINS_RS:-$(cd "$(dirname "$0")/.." && pwd)/caretaker-datasource/src/pins.rs}"

# The org lists from `pins.rs`' `orgs` module: `pub const FIRST_PARTY: [&str; 2] = ["a", "b"];`
# on one line each. Whitespace-collapsed, so `$FIRST_PARTY` word-splits and the alternation regex
# builds cleanly.
orgs_from_source() {
  local name="$1"
  sed -n "/pub const ${name}:/{s/^.*= \[//;s/\];.*$//p;}" "$PINS_RS" | tr -d '"' | tr -d ',' | xargs
}
FIRST_PARTY="$(orgs_from_source FIRST_PARTY)"
RETIRED="$(orgs_from_source RETIRED)"
if [ -z "$FIRST_PARTY" ] || [ -z "$RETIRED" ]; then
  echo "ERROR: could not read the org lists from $PINS_RS; the audit refuses to guess them" >&2
  exit 1
fi
ORGS="${GH_ORGS:-$FIRST_PARTY}"
MAX_TAG_PAGES=8
MAX_PAGES_PER_ORG=20

api() { gh api "$@"; }

# The org's repositories as `name<TAB>default_branch<TAB>archived`, every page.
list_repos() {
  local org="$1" page=1 out
  while [ "$page" -le "$MAX_PAGES_PER_ORG" ]; do
    out="$(api "orgs/$org/repos?per_page=100&page=$page" --jq '.[] | [.name, .default_branch, .archived] | @tsv' 2>/dev/null)" || {
      echo "ERROR: org $org page $page could not be read" >&2
      return 1
    }
    [ -z "$out" ] && return 0
    printf '%s\n' "$out"
    [ "$(printf '%s\n' "$out" | wc -l)" -lt 100 ] && return 0
    page=$((page + 1))
  done
  echo "ERROR: org $org has more than $((MAX_PAGES_PER_ORG * 100)) repositories" >&2
  return 1
}

# The repo's tag count, following pages up to MAX_TAG_PAGES ("N+" when it stopped there).
count_tags() {
  local repo="$1" page=1 total=0 n
  while [ "$page" -le "$MAX_TAG_PAGES" ]; do
    n="$(api "repos/$repo/tags?per_page=100&page=$page" --jq 'length' 2>/dev/null)" || {
      echo "ERROR: $repo: tags could not be read" >&2
      return 1
    }
    total=$((total + n))
    [ "$n" -lt 100 ] && { echo "$total"; return 0; }
    page=$((page + 1))
  done
  echo "${total}+"
}

# Does the ref track Cargo.lock?
has_lock() {
  api "repos/$1/contents/Cargo.lock?ref=$2" >/dev/null 2>&1
}

# Every Cargo.toml path in the tree at the default branch, skipping the directories whose
# manifests cargo does not read as this tree's own (target/, vendor/, node_modules/, .caretaker/).
list_manifests() {
  api "repos/$1/git/trees/$2?recursive=1" --jq \
    '.tree[] | select(.type == "blob") | select(.path | endswith("Cargo.toml")) | select(.path | test("(^|/)(target|vendor|node_modules|\\.caretaker)/") | not) | .path' 2>/dev/null
}

# The manifest body over the raw media type.
fetch_manifest() {
  api -H "Accept: application/vnd.github.raw" "repos/$1/contents/$2?ref=$3" 2>/dev/null
}

# One manifest body → one line per interesting git pin: `dep<TAB>kind<TAB>org<TAB>url`, where
# kind is rev/tag/branch/none and url is the git URL as written (scheme normalised to https://).
# See the header comment for the shapes this reads and what it refuses to guess about.
scan_manifest_body() {
  awk -v ORGS_RE="$1" '
    function kind_of(line) {
      if (line ~ /(^|[^A-Za-z])rev[ \t]*=/)     return "rev"
      if (line ~ /(^|[^A-Za-z])tag[ \t]*=/)     return "tag"
      if (line ~ /(^|[^A-Za-z])branch[ \t]*=/)  return "branch"
      return ""
    }
    function dep_key(line) {   # the leading `name =` of an inline-table opener, when it has one
      if (match(line, /^[ \t]*[A-Za-z0-9_-]+[ \t]*=[ \t]*[{]/)) {
        k = substr(line, RSTART, RLENGTH)
        sub(/^[ \t]+/, "", k); sub(/[ \t]*=.*/, "", k)
        return k
      }
      return ""
    }
    function org_from(line) {  # the org of the github.com URL on this line
      match(line, "github\\.com[:/](" ORGS_RE ")")
      o = substr(line, RSTART, RLENGTH)
      sub(/^.*github\.com[:\/]/, "", o)
      return o
    }
    function url_from(line) {
      u = "https://" substr(line, RSTART)   # RSTART: the github.com[:/]ORG match still set
      sub(/[ \t",}].*/, "", u)
      return u
    }
    function emit(d, k, o, u) { print d "\t" k "\t" o "\t" u }
    function flush() {   # a URL seen without a ref key anywhere in its block: none
      if (pending_dep != "") {
        emit(pending_dep, "none", pending_org, pending_url)
        pending_dep = ""; pending_org = ""; pending_url = ""
      }
    }
    BEGIN { pending_dep = ""; pending_org = ""; pending_url = ""; inline_dep = ""; brace = 0; table_dep = "" }
    {
      line = $0
      # A table header resets block state; a per-dependency header names its own dep.
      if (line ~ /^[ \t]*\[/) {
        flush()
        inline_dep = ""; brace = 0; table_dep = ""
        if (match(line, /dependencies\.[A-Za-z0-9_-]+/)) {
          pre = (RSTART > 1) ? substr(line, RSTART - 1, 1) : "["
          if (pre == "[" || pre == ".") {
            table_dep = substr(line, RSTART, RLENGTH)
            sub(/^dependencies\./, "", table_dep)
          }
        }
        next
      }
      # Inside a multi-line inline table every line belongs to the dep that opened it.
      if (brace) {
        if (line ~ /git[ \t]*=[ \t]*"/ && match(line, "github\\.com[:/](" ORGS_RE ")")) {
          flush()
          o = org_from(line); u = url_from(line)
          if (kind_of(line) != "") {
            emit(inline_dep != "" ? inline_dep : "?", kind_of(line), o, u)
          } else {
            pending_dep = (inline_dep != "" ? inline_dep : "?"); pending_org = o; pending_url = u
          }
        } else if (pending_dep != "" && kind_of(line) != "") {
          emit(pending_dep, kind_of(line), pending_org, pending_url)
          pending_dep = ""; pending_org = ""; pending_url = ""
        }
        if (line ~ /[}]/) { flush(); brace = 0; inline_dep = "" }
        next
      }
      # An inline-table opener, with or without its git URL on the same line.
      if (match(line, /^[ \t]*[A-Za-z0-9_-]+[ \t]*=[ \t]*[{]/)) {
        inline_dep = dep_key(line)
        if (line !~ /[}]/) { brace = 1 }
      }
      # A git dependency on one of the orgs this audit judges.
      if (line ~ /git[ \t]*=[ \t]*"/ && match(line, "github\\.com[:/](" ORGS_RE ")")) {
        o = org_from(line); u = url_from(line)
        d = dep_key(line)
        if (d == "") d = (inline_dep != "" ? inline_dep : table_dep)
        k = kind_of(line)
        if (k != "") {
          flush()
          emit(d, k, o, u)
        } else {
          flush()   # the previous pin never got its ref: none
          pending_dep = (d != "" ? d : "?"); pending_org = o; pending_url = u
        }
        next
      }
      # A ref key on its own line belongs to the URL still missing one (table form).
      if (pending_dep != "" && kind_of(line) != "") {
        emit(pending_dep, kind_of(line), pending_org, pending_url)
        pending_dep = ""; pending_org = ""; pending_url = ""
      }
    }
    END { flush() }
  '
}

# ---------------------------------------------------------------- the audit

# The scanner's self-check: one fixture manifest holding a first-party rev pin and a retired-org
# URL must scan to exactly those two rows, first-party and retired. When the scanner cannot see
# pins it knows are there (the over-escaped regex class of bug), the audit is a table of
# nothing, so it stops before wasting the API walk.
self_check() {
  local fixture='[dependencies]
wirefold = { git = "https://github.com/webfold-ai/wirefold", rev = "28d87579" }
old = { git = "https://github.com/Ptyktos/relayfold", rev = "c8ffabe" }
'
  local out
  out="$(printf '%s\n' "$fixture" | scan_manifest_body "$ALL_ORGS_RE")" || return 1
  if ! printf '%s\n' "$out" | grep -q $'^wirefold\trev\twebfold-ai\thttps://github.com/webfold-ai/wirefold$'; then
    echo "ERROR: scanner self-check: the first-party rev pin was not classified first-party" >&2
    printf '%s\n' "$out" | sed 's/^/  /' >&2
    return 1
  fi
  if ! printf '%s\n' "$out" | grep -q $'^old\trev\tPtyktos\thttps://github.com/Ptyktos/relayfold$'; then
    echo "ERROR: scanner self-check: the retired-org URL was not classified retired" >&2
    printf '%s\n' "$out" | sed 's/^/  /' >&2
    return 1
  fi
}

ALL_ORGS_RE="$(printf '%s' "$FIRST_PARTY $RETIRED" | sed 's/ /|/g')"
if ! self_check; then
  exit 1
fi
work="$(mktemp -d)"
trap 'rm -f "$work"/*.tmp; rmdir "$work"' EXIT
failed=0
rows=()
n_repos=0
n_first_party_pins=0
n_retired_urls=0
repos_with_retired=0
repos_with_rev_or_branch=0

: >"$work/retired-all.tmp"
for org in $ORGS; do
  repos_tmp="$work/repos.tmp"
  if ! list_repos "$org" >"$repos_tmp"; then
    echo "ERROR: org $org could not be listed" >&2
    failed=1
    continue
  fi
  while IFS=$'\t' read -r name branch archived; do
    [ -z "${name:-}" ] && continue
    repo="$org/$name"
    n_repos=$((n_repos + 1))
    label="$repo"
    [ "${archived:-false}" = "true" ] && label="$repo *(archived)*"

    if ! tags="$(count_tags "$repo")"; then
      echo "ERROR: $repo: skipped" >&2
      failed=1
      continue
    fi

    if has_lock "$repo" "$branch"; then lock="yes"; else lock="no"; fi

    : >"$work/pins.tmp"
    : >"$work/retired.tmp"
    if ! manifests="$(list_manifests "$repo" "$branch")"; then
      echo "ERROR: $repo: tree could not be read" >&2
      failed=1
      continue
    fi
    while IFS= read -r path; do
      [ -z "$path" ] && continue
      if ! body="$(fetch_manifest "$repo" "$path" "$branch")"; then
        echo "ERROR: $repo/$path could not be read" >&2
        failed=1
        continue
      fi
      printf '%s\n' "$body" | scan_manifest_body "$ALL_ORGS_RE" >>"$work/pins.tmp"
    done <<<"$manifests"

    # Split the pins into first-party and retired by the org each URL is under.
    : >"$work/fp.tmp"
    while IFS=$'\t' read -r dep kind p_org p_url; do
      [ -z "${dep:-}" ] && continue
      lc="$(printf '%s' "$p_org" | tr '[:upper:]' '[:lower:]')"
      is_fp=0
      is_ret=0
      for f in $FIRST_PARTY; do
        [ "$lc" = "$(printf '%s' "$f" | tr '[:upper:]' '[:lower:]')" ] && is_fp=1
      done
      for r in $RETIRED; do
        [ "$lc" = "$(printf '%s' "$r" | tr '[:upper:]' '[:lower:]')" ] && is_ret=1
      done
      if [ "$is_fp" = 1 ]; then
        printf '%s:%s\n' "$dep" "$kind" >>"$work/fp.tmp"
      elif [ "$is_ret" = 1 ]; then
        printf '%s\n' "$p_url" >>"$work/retired.tmp"
      fi
    done <"$work/pins.tmp"

    n_fp_here=0
    [ -s "$work/fp.tmp" ] && n_fp_here="$(wc -l <"$work/fp.tmp" | tr -d " ")"
    n_first_party_pins=$((n_first_party_pins + n_fp_here))
    n_rev_or_branch_here=0
    if [ -s "$work/fp.tmp" ]; then
      n_rev_or_branch_here="$(grep -c -E ':(rev|branch)$' "$work/fp.tmp" || true)"
    fi
    repos_with_rev_or_branch=$((repos_with_rev_or_branch + (n_rev_or_branch_here > 0 ? 1 : 0)))

    fp_summary=""
    if [ -s "$work/fp.tmp" ]; then
      fp_summary="$(sort "$work/fp.tmp" | uniq -c | awk '{printf "%s×%s, ", $2, $1}' | sed 's/, $//')"
    fi
    [ -z "$fp_summary" ] && fp_summary="–"

    retired_urls=""
    [ -s "$work/retired.tmp" ] && retired_urls="$(sort -u "$work/retired.tmp")"
    retired_cell="–"
    if [ -n "$retired_urls" ]; then
      retired_cell="$(printf '%s\n' "$retired_urls" | awk 'NR > 1 { printf ", " } { printf "%s", $0 }')"
      cat "$work/retired.tmp" >>"$work/retired-all.tmp"
      n_retired_urls=$((n_retired_urls + $(printf '%s\n' "$retired_urls" | wc -l)))
      repos_with_retired=$((repos_with_retired + 1))
    fi

    rows+=("| $label | $branch | $tags | $lock | $fp_summary | $retired_cell |")
  done <"$repos_tmp"
done

echo "## Fleet basis audit ($(date -u +%Y-%m-%dT%H:%M:%SZ), read-only over the GitHub API)"
echo
echo "$n_repos repositories of $ORGS at their default branch. \`tags\` counts release tags; \`pins\` are the first-party git dependency lines by crate and kind (\`none\` = no ref at all); \`retired\` lists git URLs under retired organizations ($RETIRED)."
echo
echo "| repo | default branch | tags | lock tracked? | first-party pins (crate:kind×count) | retired-org URLs |"
echo "|---|---|---|---|---|---|"
for row in "${rows[@]}"; do echo "$row"; done
echo
echo "**Totals:** $n_repos repositories, $n_first_party_pins first-party pin lines ($repos_with_rev_or_branch repositories carry at least one first-party \`rev\`/\`branch\` pin), $n_retired_urls retired-org URLs across $repos_with_retired repositories."
if [ "$failed" -ne 0 ]; then
  echo
  echo "**A repository above could not be read completely (its error is on stderr): this audit is incomplete, not clean.**"
  exit 1
fi
exit 0
