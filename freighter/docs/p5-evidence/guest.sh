#!/bin/sh
# Run the script on stdin inside the staging guest. The recorded run used a pinned-host-key SSH path to the
# hypervisor and its container shell; that host is internal and not named here.
exec ${STAGING_GUEST_SHELL:?set STAGING_GUEST_SHELL to a command that runs bash -s inside the staging guest}
