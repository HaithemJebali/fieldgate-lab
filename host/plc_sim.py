"""Simulated PLC for a heated tank. Modbus/TCP server on port 5020.
holding 0: setpoint (0.1 degC)  holding 1: pump speed (%)  coil 0: pump on
input 0: temperature (0.1 degC)  input 1: heater on  input 2: pressure (mbar)"""
import asyncio
from pymodbus.datastore import (ModbusSequentialDataBlock,
                                ModbusServerContext, ModbusSlaveContext)
from pymodbus.server import StartAsyncTcpServer

store = ModbusSlaveContext(
    co=ModbusSequentialDataBlock(0, [1] + [0] * 7),
    di=ModbusSequentialDataBlock(0, [0] * 8),
    hr=ModbusSequentialDataBlock(0, [600, 40] + [0] * 6),
    ir=ModbusSequentialDataBlock(0, [200, 0, 1000] + [0] * 5),
    zero_mode=True)


async def process():
    temp, tick = 20.0, 0
    while True:
        setpoint = store.getValues(3, 0, 1)[0] / 10
        speed = store.getValues(3, 1, 1)[0]
        pump = store.getValues(1, 0, 1)[0]
        heater = temp < setpoint            # simple two-point control
        temp += 0.8 if heater else -0.2
        pressure = 1000 + (speed * 5 if pump else 0)
        store.setValues(4, 0, [int(temp * 10), int(heater), pressure])
        tick += 1
        if tick % 5 == 0:
            alarm = "  ALARM: tank over-temperature!" if temp > 90 else ""
            print(f"PLC: temp {temp:5.1f} C  setpoint {setpoint:5.1f} C  "
                  f"heater {'on ' if heater else 'off'}  pressure {pressure} mbar"
                  f"{alarm}", flush=True)
        await asyncio.sleep(1)


async def main():
    asyncio.create_task(process())
    await StartAsyncTcpServer(
        context=ModbusServerContext(slaves=store, single=True),
        address=("0.0.0.0", 5020))

asyncio.run(main())
