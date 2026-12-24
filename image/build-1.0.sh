#!/bin/sh
# Builds the FieldGate disk image: build/fieldgate.raw
set -eu
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/esp/EFI/BOOT

mmdebstrap --variant=minbase --components=main,universe "$@" \
  --include=systemd-sysv,udev,kmod,linux-image-virtual,iproute2,iputils-ping,\
openssh-server,systemd-resolved,ca-certificates,python3,python3-venv \
  --customize-hook='sync-in overlay /' \
  --customize-hook='chroot "$1" python3 -m venv /opt/fieldgate/venv' \
  --customize-hook='chroot "$1" /opt/fieldgate/venv/bin/pip install -q \
      -r /opt/fieldgate/requirements.txt' \
  --customize-hook='mkdir -p "$1/var/lib/fieldgate"' \
  --customize-hook='echo root:fieldgate | chroot "$1" chpasswd' \
  --customize-hook='chroot "$1" systemctl enable systemd-networkd \
      fieldgated fieldgate-webui fieldgate-debug.socket' \
  noble build/rootfs http://archive.ubuntu.com/ubuntu

# Unified kernel image: kernel + command line in one EFI binary
ukify build --linux=build/rootfs/boot/vmlinuz \
  --cmdline="root=PARTUUID=5d2a7c0e-6f1b-4c3e-9a8d-0f1e2d3c4b5a rw console=ttyS0" \
  --output=build/esp/EFI/BOOT/BOOTX64.EFI

# GPT disk with an EFI system partition and the root file system
systemd-repart --offline=yes --empty=create --size=auto --definitions=repart.d \
  --copy-source=build build/fieldgate.raw
cp /usr/share/OVMF/OVMF_VARS_4M.fd build/OVMF_VARS.fd
# hand the image to the user who called sudo
if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER": build/fieldgate.raw build/OVMF_VARS.fd; fi
echo "Image ready: build/fieldgate.raw"
