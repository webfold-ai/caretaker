#!/bin/bash
# Test the configuration classifier used by proof-staging.sh against placeholder / proof configurations and look-alike variants.
# usage: test-guard.sh        (needs only bash + awk; writes to a private temp directory and removes it)
set -u
. "$(dirname "$0")/lib.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0
want() { # name expected-prefix file env
  got=$(classify_cfg "$3" "$4")
  case $got in
    "$2"*) echo "PASS  $1 -> $got" ;;
    *) echo "FAIL  $1: wanted $2, got $got"; fail=1 ;;
  esac
}
head_part='service:
  address: "127.0.0.1:3000"
  metrics_address: "127.0.0.1:3001"
  auth_required: true
index_path: /var/lib/x/index
store:
  name: "b"
'
PH_URL='"https://placeholder-staging.cloudflareaccess.com"'
PH_AUD='"placeholder-audience-staging-not-a-real-tag"'
PH_PUB='["placeholder-staging-publisher.access"]'
w() { f=$1; shift; printf '%s' "$head_part" > "$T/$f"; printf '%s\n' "$@" >> "$T/$f"; }

# positive controls
w p1 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "placeholder (positive control)" placeholder "$T/p1" staging
w p2 "auth_team_base_url: https://placeholder-staging.cloudflareaccess.com   # a comment" "auth_audience: placeholder-audience-staging-not-a-real-tag" "auth_publish_access_ids: [ 'placeholder-staging-publisher.access' ]"
want "placeholder, bare/single-quoted values with a comment (positive control)" placeholder "$T/p2" staging
w p3 '# SELF-MINTED AUTH PROOF config (filesystem-auth-backend), not the Cloudflare Access production config' 'auth_path: /var/lib/x/auth' 'auth_tokens_pepper: "AAAAAAAAAAAAAAAAAAAAAAAA"'
want "proof config (positive control)" proof "$T/p3" staging
# the nine look-alike variants of the team-URL key / value that a prefix or key-name grep lets through
w v1 "auth_team_base_url: \"https://real-team.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v1 real team URL" refuse "$T/v1" staging
w v2 "auth_team_base_url: \"https://placeholder-.evil.example\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v2 'placeholder-' prefix on a real host" refuse "$T/v2" staging
w v3 "\"auth_team_base_url\": \"https://real-team.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v3 quoted key, real URL" refuse "$T/v3" staging
w v4 "auth_team_base_url : \"https://real-team.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v4 space before the colon, real URL" refuse "$T/v4" staging
w v5 "'auth_team_base_url'  :   'https://real-team.cloudflareaccess.com'" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v5 single-quoted key, spaces, real URL" refuse "$T/v5" staging
w v6 "auth_audience: \"real-audience-tag\"" "auth_publish_access_ids: [\"real.access\"]"
want "v6 audience/publisher keys but NO team-URL key" refuse "$T/v6" staging
w v7 "  auth_team_base_url: \"https://real-team.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v7 indented key" refuse "$T/v7" staging
w v8 "auth_team_base_url: \"https://placeholder-staging.cloudflareaccess.com\"" "auth_team_base_url: \"https://real-team.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v8 duplicate key (placeholder then real)" refuse "$T/v8" staging
w v9 "auth_team_base_url: \"https://placeholder-staging.cloudflareaccess.com\"x" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v9 junk after the closing quote" refuse "$T/v9" staging
w v10 "auth_team_base_url: \"https://placeholder-production.cloudflareaccess.com\"" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "v10 the other environment's placeholder" refuse "$T/v10" staging
printf '%sauth_team_base_url: "https://real-team.cloudflareaccess.com"\r\nauth_audience: %s\r\nauth_publish_access_ids: %s\r\n' "$head_part" "$PH_AUD" "$PH_PUB" > "$T/v11"
want "v11 CRLF line endings, real URL" refuse "$T/v11" staging
w v12 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'auth_path: /var/lib/x/auth' 'auth_tokens_pepper: "AAAAAAAAAAAAAAAAAAAAAAAA"'
want "v12 Cloudflare and filesystem-auth keys together" refuse "$T/v12" staging
w v13 'auth_path: /var/lib/x/auth' 'auth_tokens_pepper: "AAAAAAAAAAAAAAAAAAAAAAAA"'
want "v13 filesystem-auth keys without the proof marker" refuse "$T/v13" staging
w v14 "auth_allow_full_access_without_any_checks: true"
want "v14 open-access key" refuse "$T/v14" staging
: > "$T/v15"
want "v15 empty file" refuse "$T/v15" staging
w v16 "# nothing relevant"
want "v16 neither placeholder nor proof" refuse "$T/v16" staging
ln -s "$T/p1" "$T/v17"
want "v17 symlink to a placeholder" refuse "$T/v17" staging
# second review round: merge keys / anchors / aliases / flow mappings, and CRLF with EXACT placeholder values
w a1 '# SELF-MINTED AUTH PROOF config (filesystem-auth-backend), not the Cloudflare Access production config' 'auth_path: /var/lib/x/auth' 'auth_tokens_pepper: "AAAAAAAAAAAAAAAAAAAAAAAA"' '<<: {auth_team_base_url: "https://team.cloudflareaccess.com"}'
want "a1 proof marker + fs keys + merge key smuggling a real team URL" refuse "$T/a1" staging
w a2 '# SELF-MINTED AUTH PROOF config (filesystem-auth-backend), not the Cloudflare Access production config' 'auth_path: /var/lib/x/auth' 'auth_tokens_pepper: "AAAAAAAAAAAAAAAAAAAAAAAA"' 'base: &b' '  auth_team_base_url: "https://team.cloudflareaccess.com"' '<<: *b'
want "a2 anchor + alias merge" refuse "$T/a2" staging
w a3 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'extra: &a "x"'
want "a3 an anchor anywhere" refuse "$T/a3" staging
w a4 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'copy: *a'
want "a4 an alias anywhere" refuse "$T/a4" staging
w a5 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'note: "auth_team_base_url is mentioned here"'
want "a5 a watched key name inside a non-key line" refuse "$T/a5" staging
w a6 "auth_team_base_url: $PH_URL auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB"
want "a6 two watched keys on one line" refuse "$T/a6" staging
w a7 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'other: {a: 1}'
want "a7 a flow mapping outside quotes" refuse "$T/a7" staging
printf '%sauth_team_base_url: %s\r\nauth_audience: %s\r\nauth_publish_access_ids: %s\r\n' "$head_part" "$PH_URL" "$PH_AUD" "$PH_PUB" > "$T/a8"
want "a8 CRLF file with the EXACT placeholder values" refuse "$T/a8" staging
w a9 "auth_team_base_url: $PH_URL" "auth_audience: $PH_AUD" "auth_publish_access_ids: $PH_PUB" 'download_endpoint: "http://127.0.0.1:3000/downloads/{crate}/{version}"'
want "a9 braces INSIDE a quoted string are fine (positive control)" placeholder "$T/a9" staging
want "absent file (may be created)" absent "$T/does-not-exist" staging
# promoted marker: file, dangling symlink, absent
: > "$T/m1"; ln -s /nonexistent/target "$T/m2"
promoted "$T/m1" && echo "PASS  marker file refuses" || { echo "FAIL  marker file"; fail=1; }
promoted "$T/m2" && echo "PASS  dangling-symlink marker refuses" || { echo "FAIL  dangling symlink marker"; fail=1; }
promoted "$T/m3" && { echo "FAIL  absent marker refused"; fail=1; } || echo "PASS  absent marker does not refuse"
# a refused file is never overwritten
require_classified "$T/v1" staging 2>/dev/null && { echo "FAIL  require_classified accepted v1"; fail=1; } || echo "PASS  require_classified refuses v1"
require_classified "$T/p1" staging && echo "PASS  require_classified accepts the placeholder" || { echo "FAIL  require_classified"; fail=1; }
[ $fail -eq 0 ] && echo "ALL PASS" || echo "FAILURES"
exit $fail
