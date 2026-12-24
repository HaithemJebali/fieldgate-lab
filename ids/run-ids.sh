#!/bin/sh
# Watches the lab's plant network (the loopback interface) with Suricata
cd "$(dirname "$0")"
exec sudo suricata --pcap=lo -S fieldgate.rules -l log -k none \
  --set app-layer.protocols.modbus.enabled=yes \
  --set app-layer.protocols.modbus.detection-ports.dp=5020
