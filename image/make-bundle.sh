#!/bin/sh
# Creates a signed RAUC update bundle from the last build
set -eu
cd "$(dirname "$0")"
KEYS=../keys/update
VERSION=$(sed -n 's/^version = //p' overlay/etc/fieldgate/fieldgate.conf)
rm -rf build/bundle && mkdir build/bundle
cp build/root.ext4 build/fieldgate-a.efi build/fieldgate-b.efi build/bundle/
cp build/root.verity build/bundle/root-verity.img     # RAUC needs .img for raw slots
cat > build/bundle/manifest.raucm <<MANIFEST
[update]
compatible=lagerwerk-fieldgate
version=$VERSION

[bundle]
format=verity

[image.rootfs]
filename=root.ext4

[image.verity]
filename=root-verity.img
MANIFEST
rm -f build/fieldgate-$VERSION.raucb
rauc --conf=$KEYS/rauc-build.conf bundle \
  --cert=$KEYS/signing.pem --key=$KEYS/signing-key.pem \
  build/bundle build/fieldgate-$VERSION.raucb
rm -rf build/bundle
