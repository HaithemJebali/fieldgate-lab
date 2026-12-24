#!/bin/sh
# Lagerwerk lab CA: issue.sh ca | issue.sh client NAME URI | issue.sh server NAME DNS
#                   issue.sh device CSR SERIAL   (signs a CSR created on a device)
set -eu
cd "$(dirname "$0")"
case "$1" in
ca)
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -sha256 \
    -subj "/O=Lagerwerk Automation/CN=Lagerwerk Device CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout ca-key.pem -out ca.pem ;;
client|server)
  name=$2
  if [ "$1" = client ]; then
    san="URI:$3"; eku="clientAuth"
  else
    san="DNS:$3,IP:127.0.0.1,IP:10.0.2.2"; eku="serverAuth"
  fi
  openssl req -newkey rsa:2048 -nodes -subj "/O=Lagerwerk Automation/CN=$name" \
    -keyout "$name-key.pem" -out "$name.csr"
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$eku" "$san" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca-key.pem -days 825 -sha256 \
    -extfile "$name.ext" -out "$name.pem" ;;
device)
  csr=$2; serial=$3
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=URI:urn:lagerwerk:fieldgate:%s,DNS:fieldgate,IP:127.0.0.1\n' \
    "$serial" > "$serial.ext"
  openssl x509 -req -in "$csr" -CA ca.pem -CAkey ca-key.pem -days 825 -sha256 \
    -extfile "$serial.ext" -out "$serial.pem" ;;
esac
