#!/bin/sh
# Starts FieldGate in QEMU with Secure Boot firmware and a software TPM.
# Ports on the host: 5502 Modbus, 8802 Modbus/TCP Security, 4840 OPC UA,
# 8080 web, 2222 SSH, 2323 debug
# FG_DEVICE: directory with fieldgate.raw, OVMF_VARS.fd and tpm/ (default: the build)
cd "${FG_DEVICE:-$(dirname "$0")/image/build}"
mkdir -p tpm
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm/swtpm.sock \
  --daemon --log file=tpm/swtpm.log
exec qemu-system-x86_64 -machine q35,smm=on -accel kvm -accel tcg -m 1024 -smp 2 \
  -nographic -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -chardev socket,id=chrtpm,path=tpm/swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -drive file=fieldgate.raw,format=raw,if=virtio \
  -netdev user,id=n0,hostfwd=tcp::5502-:502,hostfwd=tcp::8802-:802,hostfwd=tcp::4840-:4840,\
hostfwd=tcp::8080-:8080,hostfwd=tcp::2222-:22,hostfwd=tcp::2323-:2323 \
  -device virtio-net-pci,netdev=n0
