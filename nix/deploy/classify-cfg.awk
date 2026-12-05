# Classify a Freighter registry YAML configuration without printing any value.
# usage: awk -v env=<staging|production> -f classify-cfg.awk <file>
# Prints exactly one line: "placeholder", "proof" or "refuse:<reason>".
#
#   placeholder  the Cloudflare Access backend with the EXACT placeholder team URL, audience and publisher id for <env>,
#                each key present exactly once at column 0, and no filesystem-auth keys;
#   proof        a configuration written by proof-staging.sh (marker comment, filesystem-auth keys, no Cloudflare keys);
#   refuse       anything else (a real or look-alike team URL, Cloudflare keys without a team URL, duplicate or indented keys,
#                the open-access key, an unparsable value, an empty file).
# Only top-level `key: value` lines are understood; any other construct that mentions a watched key is refused.
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
# value after the colon: handles "double", 'single' and bare scalars, a trailing " # comment", and refuses anything odd
function scalar(rest,    c, q, i, out) {
  rest = trim(rest)
  c = substr(rest, 1, 1)
  if (c == "\"" || c == "'") {
    q = c; out = ""
    for (i = 2; i <= length(rest); i++) {
      if (substr(rest, i, 1) == q) break
      out = out substr(rest, i, 1)
    }
    if (i > length(rest)) return "\001invalid"
    rest = trim(substr(rest, i + 1))
    if (rest != "" && substr(rest, 1, 1) != "#") return "\001invalid"
    return out
  }
  sub(/[ \t]+#.*$/, "", rest)
  return trim(rest)
}
BEGIN { n = split("auth_team_base_url auth_audience auth_publish_access_ids auth_path auth_tokens_pepper auth_allow_full_access_without_any_checks", K, " ") }
{
  sub(/\r$/, "")
  lines++
  if ($0 ~ /^# SELF-MINTED AUTH PROOF config/) marker = 1
  if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next
  for (j = 1; j <= n; j++) {
    k = K[j]
    # the key, optionally quoted, any indentation, optional space before the colon
    if (match($0, "^[ \t]*[\"']?" k "[\"']?[ \t]*:")) {
      count[k]++
      if ($0 !~ ("^" "[\"']?" k "[\"']?[ \t]*:")) indented[k] = 1
      rest = substr($0, RLENGTH + 1)
      val[k] = scalar(rest)
      if (val[k] == "\001invalid") bad[k] = 1
      if (k == "auth_publish_access_ids") { flow = rest; gsub(/[ \t"']/, "", flow); sub(/#.*$/, "", flow); pub = flow }
    }
  }
}
END {
  if (lines == 0) { print "refuse:empty file"; exit }
  cf = (count["auth_team_base_url"] + count["auth_audience"] + count["auth_publish_access_ids"]) > 0
  fs = (count["auth_path"] + count["auth_tokens_pepper"]) > 0
  if (count["auth_allow_full_access_without_any_checks"] > 0) { print "refuse:open-access key present"; exit }
  for (j = 1; j <= n; j++) { k = K[j]; if (count[k] > 1) { print "refuse:duplicate key"; exit } if (indented[k]) { print "refuse:indented key"; exit } if (bad[k]) { print "refuse:unparsable value"; exit } }
  if (cf && fs) { print "refuse:Cloudflare and filesystem-auth keys together"; exit }
  if (cf) {
    if (count["auth_team_base_url"] != 1) { print "refuse:Cloudflare keys without a team URL"; exit }
    if (val["auth_team_base_url"] != "https://placeholder-" env ".cloudflareaccess.com") { print "refuse:team URL is not the exact placeholder"; exit }
    if (count["auth_audience"] != 1 || val["auth_audience"] != "placeholder-audience-" env "-not-a-real-tag") { print "refuse:audience is not the exact placeholder"; exit }
    if (count["auth_publish_access_ids"] != 1 || pub != "[placeholder-" env "-publisher.access]") { print "refuse:publisher id is not the exact placeholder"; exit }
    print "placeholder"; exit
  }
  if (fs) {
    if (!marker) { print "refuse:filesystem-auth keys without the proof marker"; exit }
    if (count["auth_path"] != 1 || count["auth_tokens_pepper"] != 1) { print "refuse:incomplete proof configuration"; exit }
    print "proof"; exit
  }
  print "refuse:neither a placeholder nor a proof configuration"
}
