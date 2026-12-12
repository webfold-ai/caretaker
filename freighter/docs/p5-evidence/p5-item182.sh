#!/bin/bash
# item-182 cargo proof with the P5 binary (the oci build) as PROOF_BIN. RECORD OF WHAT RAN on the staging guest as root. The proof restores both units to the placeholder configs
# at its end (it removes the drop-ins and re-renders the placeholder configs), so p5-apply.sh is run again afterwards.
export PATH=/opt/rust/cargo/bin:/usr/sbin:/sbin:/usr/bin:/bin RUSTUP_HOME=/opt/rust/rustup
export FREIGHTER_PROOF_SELF_MINTED_AUTH=yes FREIGHTER_PEPPER_STAGING=/etc/freighter/pepper-nix FREIGHTER_TOKEN_STAGING=/etc/freighter/self/tok-nix FREIGHTER_S3_UNIT=freighter-s3 FREIGHTER_CLIENT_DIR=/var/lib/freighter-client
D=/root/deploy
ON=/opt/freighter/releases/p4-proxy/freighter
PREV=/opt/freighter/releases/p1b-oci/freighter
PROOF_BIN=$ON PLAIN_BIN=$PREV FREIGHTER_PROOF_VERSION=1.$((10 + $(date +%s) % 80000)).0 bash $D/proof-staging.sh 2>&1 | cut -c1-220
