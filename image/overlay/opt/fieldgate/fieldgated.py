#!/opt/fieldgate/venv/bin/python3
"""FieldGate 1.6 - gateway daemon: PLC poller, Modbus/TCP Security server,
OPC UA server with security and user roles, MQTT uplink with mutual TLS.
The device key is sealed to the TPM; systemd hands it over as a credential.
Security events are logged as 'SECURITY event=... key=value ...' lines."""
import asyncio, configparser, hashlib, hmac, json, logging, os, ssl
from pathlib import Path

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.datastore import (ModbusSequentialDataBlock,
                                ModbusServerContext, ModbusSlaveContext)
from pymodbus.server import ModbusTcpServer, ModbusTlsServer
from asyncua import Server, ua
from asyncua.common.callback import CallbackType
from asyncua.ua.object_ids import ObjectIdNames
from asyncua.crypto.permission_rules import SimpleRoleRuleset
from asyncua.crypto.truststore import TrustStore
from asyncua.crypto.validator import CertificateValidator, CertificateValidatorOptions
from asyncua.server.user_managers import UserManager
from asyncua.server.users import User, UserRole
import paho.mqtt.client as mqtt

CONF = os.environ.get("FIELDGATE_CONF", "/etc/fieldgate/fieldgate.conf")
cfg = configparser.ConfigParser()
cfg.read(CONF)
STATE = Path(cfg["device"]["state_dir"])
TLS = STATE / "tls"                    # device.crt from commissioning
CRL = STATE / "crl"                    # crl.pem from the Lagerwerk CA, if any
# decrypted by systemd (LoadCredentialEncrypted=), visible only to this service
KEY = Path(os.environ.get("CREDENTIALS_DIRECTORY", TLS)) / "device.key"
CA = cfg["device"]["ca_cert"]          # Lagerwerk Device CA (.pem), part of the image
SERIAL = cfg["device"]["serial"]
log = logging.getLogger("fieldgated")


def security(event, **fields):
    """One line per security event, easy to search and to forward."""
    details = " ".join(f"{k}={v}" for k, v in fields.items())
    log.warning("SECURITY event=%s %s", event, details)

store = ModbusSlaveContext(
    co=ModbusSequentialDataBlock(0, [0] * 8),
    di=ModbusSequentialDataBlock(0, [0] * 8),
    hr=ModbusSequentialDataBlock(0, [0] * 8),
    ir=ModbusSequentialDataBlock(0, [0] * 8),
    zero_mode=True)
context = ModbusServerContext(slaves=store, single=True)
SP_MIN = int(float(cfg["limits"]["setpoint_min"]) * 10)
SP_MAX = int(float(cfg["limits"]["setpoint_max"]) * 10)
# the values the PLC program accepts, as register values
LIMITS = {"Setpoint": (SP_MIN, SP_MAX), "PumpSpeed": (0, 100), "PumpOn": (0, 1)}


def register_value(name, value, scale):
    """Converts a value written over OPC UA into a register value,
    or returns None if the value must not reach the PLC."""
    try:
        raw = round(value * scale)
    except (TypeError, ValueError, OverflowError):     # NaN, infinity, not a number
        return None
    low, high = LIMITS[name]
    return raw if low <= raw <= high else None


def tls_context(purpose):
    """Mutual TLS: our device certificate, peers must have one from our CA."""
    ctx = ssl.create_default_context(purpose, cafile=CA)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(TLS / "device.crt", KEY)
    ctx.verify_mode = ssl.CERT_REQUIRED
    if (CRL / "crl.pem").exists():                  # refuse revoked peers
        ctx.load_verify_locations(CRL / "crl.pem")
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


async def plc_loop(opc):
    plc = AsyncModbusTcpClient(cfg["plc"]["host"], port=int(cfg["plc"]["port"]))
    await plc.connect()
    hr = await plc.read_holding_registers(0, 2, slave=1)
    co = await plc.read_coils(0, 1, slave=1)
    store.setValues(3, 0, hr.registers)
    store.setValues(1, 0, co.bits[:1])
    good = hr.registers[0]
    commands = store.getValues(3, 0, 2) + store.getValues(1, 0, 1)
    while True:
        opc_wrote = await opc.pull_writes()
        setpoint = store.getValues(3, 0, 1)[0]
        if not SP_MIN <= setpoint <= SP_MAX:       # plausibility check
            security("setpoint_rejected", value=setpoint / 10,
                     limits=f"{SP_MIN / 10}..{SP_MAX / 10}")
            store.setValues(3, 0, [good])
        good = store.getValues(3, 0, 1)[0]
        now = store.getValues(3, 0, 2) + store.getValues(1, 0, 1)
        if now != commands and not opc_wrote:       # OPC UA writes are logged with user
            security("command_changed", source="modbus",
                     setpoint=now[0] / 10, pump_speed=now[1], pump_on=now[2])
        commands = now
        await plc.write_registers(0, store.getValues(3, 0, 2), slave=1)
        await plc.write_coil(0, store.getValues(1, 0, 1)[0], slave=1)
        ir = await plc.read_input_registers(0, 3, slave=1)
        store.setValues(4, 0, ir.registers)
        await opc.push_values()
        await asyncio.sleep(float(cfg["plc"]["poll_interval"]))


class Users(UserManager):
    """OPC UA users from STATE/opcua-users: name:role:salt:hash (scrypt)."""
    ROLES = {"operator": UserRole.User, "engineer": UserRole.Admin}

    def get_user(self, iserver, username=None, password=None, certificate=None):
        try:
            lines = (STATE / "opcua-users").read_text().split()
        except OSError:
            return None
        for line in lines:
            name, role, salt, digest = line.split(":")
            if name == username and password is not None:
                check = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt),
                                       n=2**14, r=8, p=1).hex()
                if hmac.compare_digest(check, digest):
                    security("login", source="opcua", user=name, role=role)
                    return User(role=self.ROLES[role], name=name)
        security("login_failed", source="opcua", user=username)
        return None


class LoggingRuleset(SimpleRoleRuleset):
    """Operators read, engineers write - and every refusal is logged."""

    def check_validity(self, user, action_type_id, body):
        allowed = super().check_validity(user, action_type_id, body)
        if not allowed:
            security("access_denied", source="opcua", user=getattr(user, "name", None),
                     request=ObjectIdNames.get(action_type_id.Identifier, action_type_id))
        return allowed


class OpcUa:
    async def start(self):
        self.server = Server(user_manager=Users())
        await self.server.init()
        self.server.set_endpoint(cfg["opcua"]["endpoint"])
        self.server.set_server_name("FieldGate OPC UA Server")
        await self.server.set_application_uri(f"urn:lagerwerk:fieldgate:{SERIAL}")
        await self.server.load_certificate(str(TLS / "device.crt"), format="PEM")
        await self.server.load_private_key(str(KEY), format="PEM")
        self.server.set_security_policy(
            [ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt],
            permission_ruleset=LoggingRuleset())
        self.server.set_security_IDs(["Username"])        # no anonymous access
        trust = TrustStore([Path(CA).parent], [CRL] if CRL.exists() else [])
        await trust.load()
        self.server.set_certificate_validator(CertificateValidator(
            CertificateValidatorOptions.EXT_VALIDATION |
            CertificateValidatorOptions.PEER_CLIENT, trust))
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
        self.server.subscribe_server_callback(CallbackType.PostWrite, self.written)
        await self.server.start()

    async def written(self, event, dispatcher):
        """Logs every write from an OPC UA client, with user and result."""
        if not event.is_external:                   # our own value updates
            return
        names = {node.nodeid: name for name, (_, _, _, node) in self.vars.items()}
        for item, status in zip(event.request_params.NodesToWrite, event.response_params):
            security("opcua_write", user=getattr(event.user, "name", None),
                     node=names.get(item.NodeId, item.NodeId.to_string()),
                     value=item.Value.Value.Value, result=status.name)

    async def push_values(self):
        for name, (fc, addr, scale, node) in self.vars.items():
            raw = store.getValues(fc, addr, 1)[0]
            value = raw / scale if isinstance(scale, float) else int(raw)
            if self.last.get(name) != value:
                await node.write_value(value)
                self.last[name] = value

    async def pull_writes(self):
        changed = False
        for name, (fc, addr, scale, node) in self.vars.items():
            if fc == 4:
                continue
            value = await node.read_value()
            if name in self.last and value != self.last[name]:
                raw = register_value(name, value, scale)
                if raw is None:
                    security("opcua_write_rejected", node=name, value=value)
                    await node.write_value(self.last[name])    # back to the last good value
                    continue
                store.setValues(fc, addr, [raw])
                self.last[name] = value
                changed = True
        return changed


async def mqtt_loop():
    client = mqtt.Client(client_id=SERIAL)
    client.tls_set(ca_certs=CA, certfile=str(TLS / "device.crt"),
                   keyfile=str(KEY))
    while True:
        try:
            client.connect(cfg["mqtt"]["host"], int(cfg["mqtt"]["port"]))
            break
        except OSError:
            await asyncio.sleep(5)
    client.loop_start()
    while True:
        ir = store.getValues(4, 0, 3)
        msg = {"serial": SERIAL, "temperature": ir[0] / 10,
               "heater": ir[1], "pressure": ir[2]}
        client.publish(f"{cfg['mqtt']['topic']}/{SERIAL}", json.dumps(msg))
        await asyncio.sleep(5)


async def main():
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("asyncua").setLevel(logging.WARNING)
    if not (TLS / "device.crt").exists():
        raise SystemExit("device certificate missing - commission the device first")
    opc = OpcUa()
    await opc.start()
    # Modbus/TCP Security (TLS, client certificates) for the plant network,
    # plain Modbus/TCP only on the loopback interface for the web interface
    secure = ModbusTlsServer(context, sslctx=tls_context(ssl.Purpose.CLIENT_AUTH),
                             address=("0.0.0.0", int(cfg["modbus"]["tls_port"])))
    local = ModbusTcpServer(context, address=("127.0.0.1", int(cfg["modbus"]["port"])))
    # if one part fails, the whole daemon exits and systemd restarts it
    await asyncio.gather(plc_loop(opc), mqtt_loop(),
                         secure.serve_forever(), local.serve_forever())

if __name__ == "__main__":
    asyncio.run(main())
