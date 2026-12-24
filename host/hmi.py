"""HMI: shows the tank values from FieldGate via OPC UA (signed and encrypted).
python3 hmi.py            show values every 2 seconds
python3 hmi.py set 65.0   change the temperature setpoint
User and password come from FG_OPCUA_USER and FG_OPCUA_PASSWORD."""
import asyncio, os, sys
from asyncua import Client, ua

URL = "opc.tcp://127.0.0.1:4840/fieldgate/"
PKI = os.path.join(os.path.dirname(__file__), "..", "keys", "pki")


async def main():
    client = Client(URL)
    client.application_uri = "urn:lagerwerk:hmi"
    client.set_user(os.environ["FG_OPCUA_USER"])
    client.set_password(os.environ["FG_OPCUA_PASSWORD"])
    await client.set_security_string(
        f"Basic256Sha256,SignAndEncrypt,{PKI}/hmi.pem,{PKI}/hmi-key.pem,{PKI}/FG-0001.pem")
    async with client:
        tank = await client.nodes.objects.get_child("2:Tank1")
        if sys.argv[1:2] == ["set"]:
            node = await tank.get_child("2:Setpoint")
            try:
                await node.write_value(float(sys.argv[2]))
                print("Setpoint written:", sys.argv[2])
            except ua.UaStatusCodeError as e:
                print("Write refused:", e)
            return
        while True:
            values = {}
            for name in ("Temperature", "Setpoint", "HeaterOn", "Pressure"):
                values[name] = await (await tank.get_child(f"2:{name}")).read_value()
            print("HMI: " + "  ".join(f"{k} {v}" for k, v in values.items()))
            await asyncio.sleep(2)

asyncio.run(main())
