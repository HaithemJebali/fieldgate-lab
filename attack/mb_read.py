"""Read all FieldGate Modbus data without any credentials."""
import sys
from pymodbus.client import ModbusTcpClient

host, port = sys.argv[1], int(sys.argv[2])
c = ModbusTcpClient(host, port=port)
c.connect()
print("coils     :", c.read_coils(0, 4, slave=1).bits[:4])
print("holding   :", c.read_holding_registers(0, 4, slave=1).registers)
print("input     :", c.read_input_registers(0, 4, slave=1).registers)
c.close()
