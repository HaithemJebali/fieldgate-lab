#!/bin/sh
# Installs an update bundle on the test device and waits until it runs.
# ci/update-device.sh BUNDLE VERSION
set -eu
HOST=${FG_HOST:-127.0.0.1}
SSH="ssh -p 2222 -i ${FG_SSH_KEY:-keys/ssh/tech_anna} -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@$HOST"
$SSH "cat > /var/tmp/update.raucb" < "$1"
$SSH "rauc install /var/tmp/update.raucb; rc=\$?; rm -f /var/tmp/update.raucb; exit \$rc"
$SSH "systemctl reboot" || true
sleep 30
for i in $(seq 60); do                    # up to 10 minutes for boot and mark-good
  if $SSH "rauc status --output-format=json" 2>/dev/null > /tmp/rauc-status.json &&
     $SSH "grep -qx 'version = $2' /etc/fieldgate/fieldgate.conf" 2>/dev/null &&
     jq -e '.slots[] | to_entries[] | select(.value.state == "booted")
            | .value.boot_status == "good"' \
       /tmp/rauc-status.json > /dev/null; then
    echo "test device runs $2, slot marked good"
    exit 0
  fi
  sleep 10
done
echo "test device did not come up with $2" >&2
exit 1
