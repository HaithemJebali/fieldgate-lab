#!/bin/sh
# Builds FieldGate: signed UKI, dm-verity root (slot A), data partition
set -eu
cd "$(dirname "$0")"
KEYS=../keys/secureboot
rm -rf build && mkdir -p build/esp/EFI/BOOT

mmdebstrap --variant=minbase --components=main,universe "$@" \
  --include=systemd-sysv,udev,kmod,linux-image-virtual,iproute2,iputils-ping,\
openssh-server,systemd-resolved,ca-certificates,python3,python3-venv,\
dracut,libcryptsetup12,tpm2-tools \
  --customize-hook='sync-in overlay /' \
  --customize-hook='chroot "$1" python3 -m venv /opt/fieldgate/venv' \
  --customize-hook='chroot "$1" /opt/fieldgate/venv/bin/pip install -q \
      -r /opt/fieldgate/requirements.txt' \
  --customize-hook='mkdir -p "$1/var/lib/fieldgate"' \
  --customize-hook='chroot "$1" systemd-sysusers' \
  --customize-hook='chroot "$1" usermod -p "*" root' \
  --customize-hook='rm -f "$1"/etc/ssh/ssh_host_*' \
  --customize-hook='chroot "$1" systemctl enable systemd-networkd \
      fieldgated fieldgate-webui' \
  --customize-hook='chroot "$1" sh -c "dracut --force --kver \$(ls /lib/modules) \
      /boot/initrd.img"' \
  noble build/rootfs http://archive.ubuntu.com/ubuntu

# Read-only root file system and its dm-verity hash tree
mkfs.ext4 -q -L root -O ^has_journal -d build/rootfs build/root.ext4 1536M
veritysetup format build/root.ext4 build/root.verity > build/verity.txt
ROOTHASH=$(awk '/^Root hash:/ {print $3}' build/verity.txt)

# Signed unified kernel image: kernel, initrd and command line
ukify build --linux=build/rootfs/boot/vmlinuz --initrd=build/rootfs/boot/initrd.img \
  --cmdline="roothash=$ROOTHASH systemd.verity_root_data=PARTLABEL=root-a \
systemd.verity_root_hash=PARTLABEL=root-a-verity root=/dev/mapper/root ro console=ttyS0" \
  --secureboot-private-key=$KEYS/db.key --secureboot-certificate=$KEYS/db.crt \
  --output=build/esp/EFI/BOOT/BOOTX64.EFI

systemd-repart --offline=yes --empty=create --size=auto --definitions=repart.d \
  --root=build --copy-source=build build/fieldgate.raw

# UEFI variables with our own Secure Boot keys, Secure Boot enabled
GUID=$(cat $KEYS/owner.guid)
virt-fw-vars --input /usr/share/OVMF/OVMF_VARS_4M.fd --output build/OVMF_VARS.fd \
  --set-pk $GUID $KEYS/PK.crt --add-kek $GUID $KEYS/KEK.crt \
  --add-db $GUID $KEYS/db.crt --secure-boot

if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER": build/fieldgate.raw build/OVMF_VARS.fd; fi
echo "Root hash: $ROOTHASH"
echo "Image ready: build/fieldgate.raw"
