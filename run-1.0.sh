#!/bin/sh
# Starts FieldGate in QEMU. Ports on the host: 5502 Modbus, 4840 OPC UA,
# 8080 web, 2222 SSH, 2323 debug shell
cd "$(dirname "$0")/image/build"
exec qemu-system-x86_64 -machine q35 -accel kvm -accel tcg -m 1024 -smp 2 \
  -nographic \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -drive file=fieldgate.raw,format=raw,if=virtio \
  -netdev user,id=n0,hostfwd=tcp::5502-:502,hostfwd=tcp::4840-:4840,\
hostfwd=tcp::8080-:8080,hostfwd=tcp::2222-:22,hostfwd=tcp::2323-:2323 \
  -device virtio-net-pci,netdev=n0
