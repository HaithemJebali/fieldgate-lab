#!/bin/sh
# Builds FieldGate: signed UKIs for slots A and B, dm-verity root, data partition
set -eu
cd "$(dirname "$0")"
KEYS=../keys/secureboot
rm -rf build && mkdir -p build/esp/EFI/BOOT build/esp/EFI/Linux

mmdebstrap --variant=minbase --components=main,universe "$@" \
  --include=systemd-sysv,udev,kmod,linux-image-virtual,iproute2,iputils-ping,\
openssh-server,systemd-resolved,ca-certificates,python3,python3-venv,\
dracut,libcryptsetup12,tpm2-tools,rauc,rauc-service,efibootmgr \
  --customize-hook='sync-in overlay /' \
  --customize-hook='chroot "$1" python3 -m venv /opt/fieldgate/venv' \
  --customize-hook='chroot "$1" /opt/fieldgate/venv/bin/pip install -q \
      -r /opt/fieldgate/requirements.txt' \
  --customize-hook='mkdir -p "$1/var/lib/fieldgate"' \
  --customize-hook='chroot "$1" systemd-sysusers' \
  --customize-hook='chroot "$1" usermod -p "*" root' \
  --customize-hook='rm -f "$1"/etc/ssh/ssh_host_*' \
  --customize-hook='mkdir -p "$1/efi"' \
  --customize-hook='chroot "$1" systemctl enable systemd-networkd \
      fieldgated fieldgate-webui fieldgate-bootentries fieldgate-mark-good' \
  --customize-hook='chroot "$1" sh -c "dracut --force --kver \$(ls /lib/modules) \
      /boot/initrd.img"' \
  noble build/rootfs \
  "deb http://archive.ubuntu.com/ubuntu noble main universe" \
  "deb http://archive.ubuntu.com/ubuntu noble-updates main universe" \
  "deb http://archive.ubuntu.com/ubuntu noble-security main universe"

# Read-only root file system and its dm-verity hash tree
mkfs.ext4 -q -L root -O ^has_journal -d build/rootfs build/root.ext4 1536M
veritysetup format build/root.ext4 build/root.verity > build/verity.txt
ROOTHASH=$(awk '/^Root hash:/ {print $3}' build/verity.txt)

# Software bill of materials for exactly this root file system
VERSION=$(sed -n 's/^version = //p' overlay/etc/fieldgate/fieldgate.conf)
SYFT_CHECK_FOR_APP_UPDATE=false syft scan dir:build/rootfs -q \
  --source-name fieldgate --source-version "$VERSION" -o cyclonedx-json \
  | jq --arg h "$ROOTHASH" \
    '.metadata.properties += [{"name": "fieldgate:verity-roothash", "value": $h}]' \
  > build/sbom.cdx.json

# One signed unified kernel image per slot: kernel, initrd and command line.
# If the root file system does not come up within 60 s, the initrd reboots
# instead of waiting forever, so a broken slot falls back to the other one.
for slot in a b; do
  SLOT=$(echo $slot | tr ab AB)
  ukify build --linux=build/rootfs/boot/vmlinuz --initrd=build/rootfs/boot/initrd.img \
    --cmdline="roothash=$ROOTHASH systemd.verity_root_data=PARTLABEL=root-$slot \
systemd.verity_root_hash=PARTLABEL=root-$slot-verity root=/dev/mapper/root ro \
rauc.slot=$SLOT rd.timeout=60 rd.shell=0 rd.emergency=reboot console=ttyS0" \
    --secureboot-private-key=$KEYS/db.key --secureboot-certificate=$KEYS/db.crt \
    --output=build/fieldgate-$slot.efi
done
cp build/fieldgate-a.efi build/esp/EFI/Linux/fieldgate-a.efi
cp build/fieldgate-a.efi build/esp/EFI/BOOT/BOOTX64.EFI     # fallback: slot A

systemd-repart --offline=yes --empty=create --size=auto --definitions=repart.d \
  --root=build --copy-source=build build/fieldgate.raw

# UEFI variables with our own Secure Boot keys, Secure Boot enabled
GUID=$(cat $KEYS/owner.guid)
virt-fw-vars --input /usr/share/OVMF/OVMF_VARS_4M.fd --output build/OVMF_VARS.fd \
  --set-pk $GUID $KEYS/PK.crt --add-kek $GUID $KEYS/KEK.crt \
  --add-db $GUID $KEYS/db.crt --secure-boot

if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER": build/fieldgate.raw build/OVMF_VARS.fd; fi
echo "Root hash: $ROOTHASH"
echo "SBOM: build/sbom.cdx.json ($(jq '.components | length' build/sbom.cdx.json) components)"
echo "Image ready: build/fieldgate.raw"
