#!/opt/fieldgate/venv/bin/python3
"""FieldGate 1.0 - gateway daemon: PLC poller, Modbus/TCP server,
OPC UA server and MQTT uplink in one process."""
import asyncio, configparser, json, logging

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.datastore import (ModbusSequentialDataBlock,
                                ModbusServerContext, ModbusSlaveContext)
from pymodbus.server import StartAsyncTcpServer
from asyncua import Server, ua
import paho.mqtt.client as mqtt

cfg = configparser.ConfigParser()
cfg.read("/etc/fieldgate/fieldgate.conf")
log = logging.getLogger("fieldgated")

# Register map (same addresses on the PLC and on FieldGate)
#   holding 0: temperature setpoint, 0.1 degC   holding 1: pump speed, %
#   coil 0:    pump on
#   input 0:   tank temperature, 0.1 degC       input 1: heater on (0/1)
#   input 2:   line pressure, mbar
store = ModbusSlaveContext(
    co=ModbusSequentialDataBlock(0, [0] * 8),
    di=ModbusSequentialDataBlock(0, [0] * 8),
    hr=ModbusSequentialDataBlock(0, [0] * 8),
    ir=ModbusSequentialDataBlock(0, [0] * 8),
    zero_mode=True)
context = ModbusServerContext(slaves=store, single=True)


async def plc_loop(opc):
    plc = AsyncModbusTcpClient(cfg["plc"]["host"], port=int(cfg["plc"]["port"]))
    await plc.connect()
    # take over the PLC's current setpoints once at start-up
    hr = await plc.read_holding_registers(0, 2, slave=1)
    co = await plc.read_coils(0, 1, slave=1)
    store.setValues(3, 0, hr.registers)
    store.setValues(1, 0, co.bits[:1])
    while True:
        await opc.pull_writes()
        # forward commands to the PLC, read back the process values
        await plc.write_registers(0, store.getValues(3, 0, 2), slave=1)
        await plc.write_coil(0, store.getValues(1, 0, 1)[0], slave=1)
        ir = await plc.read_input_registers(0, 3, slave=1)
        store.setValues(4, 0, ir.registers)
        await opc.push_values()
        await asyncio.sleep(float(cfg["plc"]["poll_interval"]))


class OpcUa:
    async def start(self):
        self.server = Server()
        await self.server.init()
        self.server.set_endpoint(cfg["opcua"]["endpoint"])
        self.server.set_server_name("FieldGate OPC UA Server")
        self.server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        ns = await self.server.register_namespace("urn:lagerwerk:fieldgate")
        tank = await self.server.nodes.objects.add_object(ns, "Tank1")
        self.vars = {
            "Temperature": (4, 0, 10.0, await tank.add_variable(ns, "Temperature", 0.0)),
            "HeaterOn":    (4, 1, 1,    await tank.add_variable(ns, "HeaterOn", 0)),
            "Pressure":    (4, 2, 1,    await tank.add_variable(ns, "Pressure", 0)),
            "Setpoint":    (3, 0, 10.0, await tank.add_variable(ns, "Setpoint", 0.0)),
            "PumpSpeed":   (3, 1, 1,    await tank.add_variable(ns, "PumpSpeed", 0)),
            "PumpOn":      (1, 0, 1,    await tank.add_variable(ns, "PumpOn", 0)),
        }
        for name in ("Setpoint", "PumpSpeed", "PumpOn"):
            await self.vars[name][3].set_writable()
        self.last = {}
        await self.server.start()

    async def push_values(self):
        for name, (fc, addr, scale, node) in self.vars.items():
            raw = store.getValues(fc, addr, 1)[0]
            value = raw / scale if isinstance(scale, float) else int(raw)
            if self.last.get(name) != value:
                await node.write_value(value)
                self.last[name] = value

    async def pull_writes(self):
        # a value that differs from what we last wrote came from a client
        for name, (fc, addr, scale, node) in self.vars.items():
            if fc == 4:
                continue
            value = await node.read_value()
            if name in self.last and value != self.last[name]:
                store.setValues(fc, addr, [int(value * scale)])
                self.last[name] = value


async def mqtt_loop():
    client = mqtt.Client(client_id=cfg["device"]["serial"])
    client.username_pw_set(cfg["mqtt"]["username"], cfg["mqtt"]["password"])
    while True:
        try:
            client.connect(cfg["mqtt"]["host"], int(cfg["mqtt"]["port"]))
            break
        except OSError:
            await asyncio.sleep(5)
    client.loop_start()
    while True:
        ir = store.getValues(4, 0, 3)
        msg = {"serial": cfg["device"]["serial"], "temperature": ir[0] / 10,
               "heater": ir[1], "pressure": ir[2]}
        client.publish(cfg["mqtt"]["topic"], json.dumps(msg))
        await asyncio.sleep(5)


async def main():
    logging.basicConfig(level=logging.INFO)
    opc = OpcUa()
    await opc.start()
    asyncio.create_task(plc_loop(opc))
    asyncio.create_task(mqtt_loop())
    await StartAsyncTcpServer(context=context,
                              address=("0.0.0.0", int(cfg["modbus"]["port"])))

if __name__ == "__main__":
    asyncio.run(main())
