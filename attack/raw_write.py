"""Builds a Modbus/TCP 'Write Single Register' frame by hand with Scapy
and sends it over a plain TCP socket: raw_write.py HOST PORT ADDR VALUE"""
import socket, sys
from scapy.all import load_contrib, hexdump
load_contrib("modbus")
from scapy.contrib.modbus import ModbusADURequest, ModbusPDU06WriteSingleRegisterRequest

host, port, addr, value = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
frame = ModbusADURequest(transId=0x4242, unitId=1) / \
        ModbusPDU06WriteSingleRegisterRequest(registerAddr=addr, registerValue=value)
print("Request:")
hexdump(frame)
with socket.create_connection((host, port)) as s:
    s.sendall(bytes(frame))
    reply = s.recv(256)
print("Reply:")
hexdump(reply)
