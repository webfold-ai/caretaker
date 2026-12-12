#!/bin/bash
# P5 rollback (the staging guest, as root): turn the OCI surface on freighter-production OFF and put back the pre-P5 configuration. RECORD on this host's layout.
# Order: remove the drop-in, restore production.yaml.pre-p5 over production.yaml, daemon-reload, restart. It ends by PRINTING the verification.
# It does not touch webfold-freighter (port 3000), does not delete the OCI data directory, and does not change the enabled state of the unit.
set -u
umask 077
CONF=/etc/freighter; UNIT=freighter-production
[ -s $CONF/production.yaml.pre-p5 ] || { echo "refusing: $CONF/production.yaml.pre-p5 is missing" >&2; exit 2; }
rm -f /etc/systemd/system/$UNIT.service.d/p5-oci.conf; rmdir /etc/systemd/system/$UNIT.service.d 2>/dev/null
install -m 0600 $CONF/production.yaml.pre-p5 $CONF/production.yaml
systemctl daemon-reload; systemctl restart $UNIT; sleep 6
echo "=== rollback verification $(date -u +%FT%TZ)"
p=$(systemctl show -p MainPID --value $UNIT)
echo "unit: active=$(systemctl is-active $UNIT) enabled=$(systemctl is-enabled $UNIT 2>&1) pid=$p exe=$(readlink /proc/$p/exe) drop-ins=[$(ls /etc/systemd/system/$UNIT.service.d 2>/dev/null | tr '\n' ' ')]"
echo "journal: $(journalctl -u $UNIT --since "$(systemctl show -p ActiveEnterTimestamp --value $UNIT)" --no-pager | grep -o 'oci_enabled=[a-z]*' | tail -1)  (expect oci_enabled=false)"
r=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/v2/); echo "GET 3100 /v2/ -> $r  (the OCI surface is off: the pre-P5 module build answers 404, not 401)"
echo "GET 3100 /index/config.json -> $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/index/config.json)  (the cargo index answers: 401 without a cargo token)"
echo "GET 3100 / -> $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/)   GET 3000 / -> $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/)   GET 3000 /index/config.json -> $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/index/config.json)"
[ "$r" = 404 ] && echo "ROLLBACK VERIFIED: /v2/ is no longer served" || echo "ROLLBACK NOT VERIFIED: /v2/ answered $r"
