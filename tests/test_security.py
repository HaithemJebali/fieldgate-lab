"""FieldGate security acceptance tests. Run against a running device:
    pytest -v tests/test_security.py"""
import base64, json, os, re, socket, ssl, sys, subprocess, urllib.error, urllib.request
import pytest
from pymodbus.client import ModbusTcpClient

HOST = os.environ.get("FG_HOST", "127.0.0.1")
WEB = os.environ.get("FG_WEB", f"https://{HOST}:8080")
# the device certificate is checked against the Lagerwerk CA
TLS = ssl.create_default_context(cafile=os.environ.get("FG_CA", "keys/pki/ca.pem"))


def port_open(port):
    """True if a service accepts connections on the port. A port forwarder
    (like QEMU's) accepts first and then closes at once if nothing listens."""
    with socket.socket() as s:
        s.settimeout(3)
        if s.connect_ex((HOST, port)) != 0:
            return False
        try:
            return s.recv(1, socket.MSG_PEEK) != b""   # data: a service talks
        except socket.timeout:
            return True                                # silent, but connected
        except ConnectionResetError:
            return False


def web_get(path, user, password):
    req = urllib.request.Request(WEB + path)
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
    try:
        with urllib.request.urlopen(req, timeout=10, context=TLS) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""


def test_sr01_no_debug_shell():
    """SR-01: no unauthenticated shell on the network (T09)"""
    assert not port_open(2323)


def test_sr02_modbus_write_needs_authentication():
    """SR-02: unauthenticated Modbus clients cannot change setpoints (T01)"""
    if not port_open(5502):         # plain Modbus/TCP switched off:
        assert port_open(8802)      # then Modbus/TCP Security must answer
        return
    c = ModbusTcpClient(HOST, port=5502)
    c.connect()
    before = c.read_holding_registers(0, 1, slave=1)
    result = c.write_register(0, 1200, slave=1)
    if not result.isError():        # undo the change before failing
        c.write_register(0, before.registers[0], slave=1)
    c.close()
    assert result.isError()


def test_sr03_opcua_requires_security():
    """SR-03: OPC UA offers no endpoint without security (T02, T03)"""
    out = subprocess.run(["uadiscover", "-u", f"opc.tcp://{HOST}:4840/fieldgate/"],
                         capture_output=True, text=True, timeout=60).stdout
    assert "Endpoint" in out        # the server must answer at all
    assert "SecurityPolicy#None" not in out


def test_sr04_no_default_web_password():
    """SR-04: the factory password admin/admin is not accepted (T06)"""
    status, _ = web_get("/", "admin", "admin")
    assert status == 401


def test_sr05_no_command_injection():
    """SR-05: diagnostics input cannot run shell commands (T07)"""
    password = os.environ.get("FG_WEB_PASSWORD", "admin")
    _, body = web_get("/diag?host=127.0.0.1;id", "admin", password)
    assert "uid=" not in body


def test_sr06_ssh_no_password_login():
    """SR-06: SSH accepts public keys only (T10)"""
    out = subprocess.run(
        ["ssh", "-v", "-p", "2222", "-o", "BatchMode=yes",
         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         f"root@{HOST}", "true"],
        capture_output=True, text=True, timeout=60).stderr
    methods = [l for l in out.splitlines() if "can continue" in l]
    assert methods and "password" not in methods[0]


def ssh(command, data=None):
    """Runs a command on the device as the service technician."""
    key = os.environ.get("FG_SSH_KEY", "keys/ssh/tech_anna")
    return subprocess.run(["ssh", "-p", "2222", "-i", key, "-o", "BatchMode=yes",
                           "-o", "StrictHostKeyChecking=accept-new",
                           f"root@{HOST}", command], input=data,
                          capture_output=True, timeout=600)


def test_sr07_unsigned_update_rejected(tmp_path):
    """SR-07: an update bundle not signed by Lagerwerk is not installed (T08)"""
    content = tmp_path / "content"
    content.mkdir()
    (content / "root.ext4").write_bytes(os.urandom(4 * 1024 * 1024))
    (content / "root-verity.img").write_bytes(os.urandom(64 * 1024))
    (content / "manifest.raucm").write_text(
        "[update]\ncompatible=lagerwerk-fieldgate\nversion=99.0.0\n\n"
        "[bundle]\nformat=verity\n\n[image.rootfs]\nfilename=root.ext4\n\n"
        "[image.verity]\nfilename=root-verity.img\n")
    # the attacker copies the subject name, but cannot copy the CA's signature
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/O=Lagerwerk Automation/CN=FieldGate Release Signing",
                    "-addext", "extendedKeyUsage=codeSigning",
                    "-keyout", tmp_path / "key.pem", "-out", tmp_path / "cert.pem"],
                   check=True, capture_output=True)
    bundle = tmp_path / "evil.raucb"
    subprocess.run(["rauc", "bundle", f"--cert={tmp_path}/cert.pem",
                    f"--key={tmp_path}/key.pem", content, bundle],
                   check=True, capture_output=True)
    assert ssh("cat > /var/tmp/test.raucb", bundle.read_bytes()).returncode == 0
    result = ssh("rauc install /var/tmp/test.raucb; rc=$?; rm -f /var/tmp/test.raucb; exit $rc")
    assert result.returncode != 0
    assert b"signature verification failed" in result.stdout + result.stderr


SECRETS = [b"admin_password", b"Lw-mqtt-2024!", b"lw_live_"]


def root_partition(image):
    """Byte offset of the first Linux root partition in a GPT image."""
    table = json.loads(subprocess.run(["sfdisk", "--json", image], capture_output=True,
                                      text=True, check=True).stdout)
    sector = table["partitiontable"].get("sectorsize", 512)
    for p in table["partitiontable"]["partitions"]:
        if p["type"] == "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709":   # root (x86-64)
            return p["start"] * sector
    raise AssertionError("no root partition")


def read_from_image(image, command):
    fs = f"{image}?offset={root_partition(image)}"
    return subprocess.run(["debugfs", "-R", command, fs],
                          capture_output=True, text=True).stdout


def test_sr08_no_secrets_in_image():
    """SR-08: no shared secrets in the delivered image (T11)"""
    image = os.environ.get("FG_IMAGE", "image/build/fieldgate.raw")
    found = set()
    with open(image, "rb") as f:                         # known product secrets
        while chunk := f.read(64 * 1024 * 1024):
            found |= {s for s in SECRETS if s in chunk}
    assert not found
    assert "ssh_host_" not in read_from_image(image, "ls /etc/ssh")   # host keys
    shadow = read_from_image(image, "cat /etc/shadow")
    assert re.search(r"^root:\*:", shadow, re.M)          # no root password at all


def test_sr11_boot_chain_signed(tmp_path):
    """SR-11: the kernel image is signed and the root file system verity-protected (T12)"""
    image = os.environ.get("FG_IMAGE", "image/build/fieldgate.raw")
    cert = os.environ.get("FG_DB_CERT", "keys/secureboot/db.crt")
    uki = tmp_path / "BOOTX64.EFI"
    subprocess.run(["mcopy", "-i", f"{image}@@1M", "::EFI/BOOT/BOOTX64.EFI", uki], check=True)
    verify = subprocess.run(["sbverify", "--cert", cert, uki], capture_output=True, text=True)
    assert "Signature verification OK" in verify.stdout + verify.stderr
    cmdline = tmp_path / "cmdline"
    subprocess.run(["objcopy", "-O", "binary", "--only-section=.cmdline", uki, cmdline], check=True)
    assert "roothash=" in cmdline.read_text()


def modbus_tls_read(cert, key):
    """Reads holding register 0 over Modbus/TCP Security; None if refused."""
    import asyncio
    from pymodbus.client import AsyncModbusTlsClient

    async def read():
        ctx = ssl.create_default_context(cafile=os.environ.get("FG_CA", "keys/pki/ca.pem"))
        ctx.check_hostname = False
        ctx.load_cert_chain(cert, key)
        c = AsyncModbusTlsClient(HOST, port=8802, sslctx=ctx, timeout=5, retries=0)
        try:
            if not await c.connect():
                return None
            r = await c.read_holding_registers(0, 1, slave=1)
            return None if r.isError() else r.registers
        except Exception:
            return None
        finally:
            c.close()
    return asyncio.run(read())


def test_sr12_revoked_certificate_refused():
    """SR-12: a revoked client certificate is refused, a valid one accepted (T05)"""
    pki = os.environ.get("FG_PKI", "keys/pki")
    assert modbus_tls_read(f"{pki}/engineering.pem", f"{pki}/engineering-key.pem")
    assert modbus_tls_read(f"{pki}/contractor.pem", f"{pki}/contractor-key.pem") is None


def test_sr10_setpoint_change_is_logged():
    """SR-10: a setpoint change is logged with the user who made it (T15)"""
    import asyncio, random
    from asyncua import Client
    pki = os.environ.get("FG_PKI", "keys/pki")
    value = round(random.uniform(55.0, 65.0), 1)     # a value we can recognize

    async def write():
        client = Client(f"opc.tcp://{HOST}:4840/fieldgate/")
        client.application_uri = "urn:lagerwerk:engineering"
        client.set_user(os.environ.get("FG_OPCUA_USER", "erik"))
        client.set_password(os.environ.get("FG_OPCUA_PASSWORD", "Engineer-Line1-2026"))
        await client.set_security_string(
            f"Basic256Sha256,SignAndEncrypt,{pki}/engineering.pem,"
            f"{pki}/engineering-key.pem,{pki}/FG-0001.pem")
        async with client:
            tank = await client.nodes.objects.get_child("2:Tank1")
            await (await tank.get_child("2:Setpoint")).write_value(value)
    asyncio.run(write())
    log = ssh("journalctl -u fieldgated -b --no-pager -o cat | grep 'SECURITY event=opcua_write'")
    expected = f"user={os.environ.get('FG_OPCUA_USER', 'erik')} node=Setpoint value={value}"
    assert expected.encode() in log.stdout


def test_sr09_no_known_vulnerabilities():
    """SR-09: no known vulnerabilities in the release, except those assessed in VEX (T13)"""
    sbom = os.environ.get("FG_SBOM", "image/build/sbom.cdx.json")
    vex = os.environ.get("FG_VEX", "image/build/vex.cdx.json")
    result = subprocess.run([sys.executable, "vuln/check.py", sbom, "--vex", vex],
                            capture_output=True, text=True, timeout=600)
    print(result.stdout)
    assert result.returncode == 0


def test_sr13_invalid_values_do_not_stop_the_gateway():
    """SR-13: invalid values are rejected and logged; the data flow continues (T14)"""
    import asyncio, math
    from asyncua import Client
    pki = os.environ.get("FG_PKI", "keys/pki")

    async def write(values):
        client = Client(f"opc.tcp://{HOST}:4840/fieldgate/")
        client.application_uri = "urn:lagerwerk:engineering"
        client.set_user(os.environ.get("FG_OPCUA_USER", "erik"))
        client.set_password(os.environ.get("FG_OPCUA_PASSWORD", "Engineer-Line1-2026"))
        await client.set_security_string(
            f"Basic256Sha256,SignAndEncrypt,{pki}/engineering.pem,"
            f"{pki}/engineering-key.pem,{pki}/FG-0001.pem")
        async with client:
            tank = await client.nodes.objects.get_child("2:Tank1")
            setpoint = await tank.get_child("2:Setpoint")
            for value in values:
                await setpoint.write_value(value)
                await asyncio.sleep(3)                   # a few poll cycles
    asyncio.run(write([math.nan, math.inf, 1e9, 61.5]))
    # the valid value after the invalid ones arrived: the poll loop still runs
    assert modbus_tls_read(f"{pki}/engineering.pem", f"{pki}/engineering-key.pem") == [615]
    log = ssh("journalctl -u fieldgated -b --no-pager -o cat"
              " | grep 'SECURITY event=opcua_write_rejected'").stdout
    for value in (b"nan", b"inf", b"1000000000.0"):
        assert b"node=Setpoint value=" + value in log
