"""Write one holding register on a Modbus device: mb_write.py HOST PORT ADDR VALUE"""
import sys
from pymodbus.client import ModbusTcpClient

host, port, addr, value = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
c = ModbusTcpClient(host, port=port)
c.connect()
result = c.write_register(addr, value, slave=1)
print("write", "failed:" if result.isError() else "accepted:", result)
c.close()
