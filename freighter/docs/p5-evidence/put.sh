#!/bin/bash
# put.sh <local file> <guest path>: install a script on the staging guest (heredoc, no scp)
{ echo "cat > $2 <<'EOS_P5'"; cat "$1"; echo EOS_P5; echo "chmod 700 $2"; } | "$(dirname "$0")/guest.sh"
