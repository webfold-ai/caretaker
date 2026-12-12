#!/bin/bash
# P5 state snapshot (read-only): units, processes, config HASHES (never contents), and the plain HTTP answers of both surfaces. Run on the staging guest as root.
# usage: p5-state.sh <label>
echo "=== state snapshot: $1  $(date -u +%FT%TZ)  host=$(hostname)"
for u in webfold-freighter freighter-production; do
  p=$(systemctl show -p MainPID --value $u)
  echo "--- $u active=$(systemctl is-active $u) pid=$p exe=$(readlink /proc/$p/exe) since=$(systemctl show -p ActiveEnterTimestamp --value $u)"
  echo "    ExecStart: $(systemctl show -p ExecStart --value $u | grep -o 'path=[^;]*' | head -1)"
  echo "    drop-ins: $(ls /etc/systemd/system/$u.service.d 2>/dev/null | tr '\n' ' ')"
  echo "    is-enabled: $(systemctl is-enabled $u 2>&1)   (a unit that is active but not enabled does not come back after a reboot)"
  echo "    process binary: sha256 $(sha256sum /proc/$p/exe | cut -c1-64)  (of /proc/$p/exe, the running image)"
  echo "    unit file sha256: $(sha256sum /etc/systemd/system/$u.service | cut -c1-16)"
  echo "    oci_enabled in journal: $(journalctl -u $u --since "$(systemctl show -p ActiveEnterTimestamp --value $u)" --no-pager | grep -o 'oci_enabled=[a-z]*' | tail -1)"
done
echo "--- config file hashes (hash only; the contents are never printed)"
for f in /etc/freighter/nix-staging.yaml /etc/freighter/production.yaml; do
  env=staging; case $f in *production*) env=production;; esac
  echo "    $f sha256 $(sha256sum $f | cut -c1-16) class=$(awk -v env=$env -f /root/deploy/classify-cfg.awk $f)"
done
echo "--- /opt/freighter/current -> $(readlink /opt/freighter/current)  sha256 $(sha256sum /opt/freighter/current/freighter | cut -c1-64)"
for port in 3000 3100; do
  echo "--- port $port"
  for path in / /v2/ /healthcheck /index/config.json; do
    printf '    GET %-18s -> ' "$path"
    curl -s -D - -o /root/.p5body "http://127.0.0.1:$port$path" 2>&1 | head -1 | tr -d '\r' | tr '\n' ' '
    printf 'body[0:80]=%s\n' "$(head -c 80 /root/.p5body | tr '\n' ' ')"
  done
done
rm -f /root/.p5body
