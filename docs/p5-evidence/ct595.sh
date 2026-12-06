#!/bin/bash
# Run the script on stdin inside CT 595 (staging guest on mini1) via the pinned-host-key SSH path.
SSH_AUTH_SOCK=/run/user/1000/gcr/ssh ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/ctown/.cache/webfold-gui-launch-20261123/known_hosts-pve-pinned -o BatchMode=yes -o IdentitiesOnly=yes root@10.0.103.2 'pct exec 595 -- bash -s'
