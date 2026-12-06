# Classify a Freighter registry YAML configuration without printing any value.
# usage: awk -v env=<staging|production> -f classify-cfg.awk <file>
# Prints exactly one line: "placeholder", "proof" or "refuse:<reason>".
#
#   placeholder  the Ory (auth.webfold.ai) backend with the EXACT placeholder issuer, audience and publisher subject for <env>,
#                each key present exactly once at column 0, and no filesystem-auth keys;
#   proof        a configuration written by proof-staging.sh (marker comment, filesystem-auth keys, no Ory keys);
#   refuse       anything else (a real or look-alike issuer, Ory keys without an issuer, duplicate or indented keys,
#                the open-access key, an unparsable value, an empty file).
# Only top-level `key: value` lines are understood; any other construct that mentions a watched key is refused.
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
# the line with every "double" and 'single' quoted segment removed (used to look for YAML constructs outside strings)
function strip_quoted(s,    out, i, c, q) {
  out = ""; q = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (q != "") { if (c == q) q = ""; continue }
    if (c == "\"" || c == "'") { q = c; continue }
    out = out c
  }
  return out
}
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
BEGIN { n = split("auth_issuer auth_audience auth_publish_subjects auth_jwks_url auth_path auth_tokens_pepper auth_allow_full_access_without_any_checks", K, " ") }
{
  if (index($0, "\r") > 0) cr = 1
  lines++
  if ($0 ~ /^# SELF-MINTED AUTH PROOF config/) marker = 1
  if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next
  # YAML constructs that can smuggle a key past a line parser: merge keys, anchors, aliases, flow mappings (outside quoted strings)
  u = strip_quoted($0)
  if (u ~ /<<[ \t]*:/ || u ~ /&/ || u ~ /\*/ || u ~ /\{/) structural = 1
  # a line that mentions a watched key NAME must be exactly one plain top-level `key: value` line for that key
  names = 0
  for (j = 1; j <= n; j++) {
    if (index($0, K[j]) > 0) {
      names++
      only = K[j]
      if (!match($0, "^[\"']?" K[j] "[\"']?[ \t]*:")) nonplain = 1
      rest2 = $0; if (gsub(K[j], "", rest2) > 1) nonplain = 1
    }
  }
  if (names > 1) nonplain = 1
  for (j = 1; j <= n; j++) {
    k = K[j]
    # the key, optionally quoted, any indentation, optional space before the colon
    if (match($0, "^[ \t]*[\"']?" k "[\"']?[ \t]*:")) {
      count[k]++
      if ($0 !~ ("^" "[\"']?" k "[\"']?[ \t]*:")) indented[k] = 1
      rest = substr($0, RLENGTH + 1)
      val[k] = scalar(rest)
      if (val[k] == "\001invalid") bad[k] = 1
      if (k == "auth_publish_subjects") { flow = rest; gsub(/[ \t"']/, "", flow); sub(/#.*$/, "", flow); pub = flow }
    }
  }
}
END {
  if (lines == 0) { print "refuse:empty file"; exit }
  if (cr) { print "refuse:carriage return in file (CRLF is not accepted)"; exit }
  if (structural) { print "refuse:merge key, anchor, alias or flow mapping"; exit }
  if (nonplain) { print "refuse:a watched key name appears in a line that is not a plain top-level key line"; exit }
  cf = (count["auth_issuer"] + count["auth_audience"] + count["auth_publish_subjects"] + count["auth_jwks_url"]) > 0
  fs = (count["auth_path"] + count["auth_tokens_pepper"]) > 0
  if (count["auth_allow_full_access_without_any_checks"] > 0) { print "refuse:open-access key present"; exit }
  for (j = 1; j <= n; j++) { k = K[j]; if (count[k] > 1) { print "refuse:duplicate key"; exit } if (indented[k]) { print "refuse:indented key"; exit } if (bad[k]) { print "refuse:unparsable value"; exit } }
  if (cf && fs) { print "refuse:Ory and filesystem-auth keys together"; exit }
  if (cf) {
    if (count["auth_jwks_url"] > 0) { print "refuse:auth_jwks_url is not part of a placeholder"; exit }
    if (count["auth_issuer"] != 1) { print "refuse:Ory keys without an issuer"; exit }
    if (val["auth_issuer"] != "https://placeholder-" env ".invalid") { print "refuse:issuer is not the exact placeholder"; exit }
    if (count["auth_audience"] != 1 || val["auth_audience"] != "placeholder-audience-" env "-not-a-real-tag") { print "refuse:audience is not the exact placeholder"; exit }
    if (count["auth_publish_subjects"] != 1 || pub != "[placeholder-" env "-publisher]") { print "refuse:publisher subject is not the exact placeholder"; exit }
    print "placeholder"; exit
  }
  if (fs) {
    if (!marker) { print "refuse:filesystem-auth keys without the proof marker"; exit }
    if (count["auth_path"] != 1 || count["auth_tokens_pepper"] != 1) { print "refuse:incomplete proof configuration"; exit }
    print "proof"; exit
  }
  print "refuse:neither a placeholder nor a proof configuration"
}
