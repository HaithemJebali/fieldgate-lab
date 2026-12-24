#!/bin/sh
# Commissions a FieldGate: device key and certificate, CRL, web and OPC UA users.
# Passwords come from FG_WEB_PASSWORD, FG_OLGA_PASSWORD and FG_ERIK_PASSWORD.
set -eu
HOST=${FG_HOST:-127.0.0.1}
SSH="ssh -p 2222 -i ${FG_SSH_KEY:-keys/ssh/tech_anna} -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@$HOST"
SERIAL=$($SSH "sed -n 's/^serial = //p' /etc/fieldgate/fieldgate.conf")
$SSH /opt/fieldgate/fieldgate-csr --new > "keys/pki/$SERIAL.csr"   # key stays on the device
keys/pki/issue.sh device "$SERIAL.csr" "$SERIAL"
$SSH "cat > /var/lib/fieldgate/tls/device.crt" < "keys/pki/$SERIAL.pem"
$SSH "mkdir -p /var/lib/fieldgate/crl && cat > /var/lib/fieldgate/crl/crl.pem" < keys/pki/crl.pem
echo "$FG_WEB_PASSWORD" | $SSH /opt/fieldgate/fieldgate-passwd
echo "$FG_OLGA_PASSWORD" | $SSH /opt/fieldgate/fieldgate-opcua-user olga operator
echo "$FG_ERIK_PASSWORD" | $SSH /opt/fieldgate/fieldgate-opcua-user erik engineer
$SSH "systemctl restart fieldgated fieldgate-webui"
echo "$SERIAL commissioned"
