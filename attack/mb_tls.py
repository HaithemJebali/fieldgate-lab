"""Modbus/TCP Security client: mb_tls.py HOST PORT CERT KEY [ADDR VALUE]
Reads the holding registers, or writes VALUE to holding register ADDR.
CERT and KEY may be '-' to connect without a client certificate."""
import asyncio, ssl, sys
from pymodbus.client import AsyncModbusTlsClient


async def main(host, port, cert, key, *write):
    ctx = ssl.create_default_context(cafile="keys/pki/ca.pem")
    ctx.check_hostname = False      # the lab reaches the device as 127.0.0.1
    if cert != "-":
        ctx.load_cert_chain(cert, key)
    c = AsyncModbusTlsClient(host, port=int(port), sslctx=ctx, timeout=5, retries=0)
    if not await c.connect():
        sys.exit("TLS connection failed")
    if write:
        r = await c.write_register(int(write[0]), int(write[1]), slave=1)
        print("write", "failed:" if r.isError() else "accepted:", r)
    else:
        r = await c.read_holding_registers(0, 2, slave=1)
        print("holding   :", r if r.isError() else r.registers)
    c.close()

asyncio.run(main(*sys.argv[1:]))
