#!/opt/fieldgate/venv/bin/python3
"""FieldGate 1.5 - web interface for status and diagnostics, over HTTPS."""
import base64, configparser, hashlib, hmac, html, ipaddress, os, ssl, subprocess, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from pymodbus.client import ModbusTcpClient

cfg = configparser.ConfigParser()
cfg.read("/etc/fieldgate/fieldgate.conf")
PASSWD = "/var/lib/fieldgate-web/passwd"     # written by fieldgate-passwd
MAX_FAILURES, LOCKOUT = 5, 60                  # 5 failures -> 60 s lockout
failures = {"count": 0, "until": 0.0}

PAGE = """<html><head><title>FieldGate</title></head><body>
<h1>FieldGate {version}</h1><p>Serial {serial}</p>{body}
<p><a href="/">Status</a> | <a href="/diag">Diagnostics</a> |
<a href="/config">Configuration</a></p></body></html>"""


def security(event, **fields):
    details = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"SECURITY event={event} {details}", file=sys.stderr, flush=True)


def check_password(user, password):
    """Compare against the scrypt hash set at commissioning."""
    try:
        salt_hex, hash_hex = open(PASSWD).read().split(":")
    except OSError:
        return False                             # not commissioned yet
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex),
                            n=2**14, r=8, p=1)
    return user == "admin" and hmac.compare_digest(digest.hex(), hash_hex.strip())


class Handler(BaseHTTPRequestHandler):
    server_version = "FieldGate"

    def authorized(self):
        if time.monotonic() < failures["until"]:
            self.send_error(429, "Too many failed logins, try again later")
            return False
        try:
            scheme, token = self.headers.get("Authorization", "").split(" ", 1)
            user, password = base64.b64decode(token).decode().split(":", 1)
            ok = scheme == "Basic" and check_password(user, password)
        except ValueError:
            ok = False
        if ok:
            failures["count"] = 0
            return True
        if self.headers.get("Authorization"):
            failures["count"] += 1
            security("login_failed", source="web", client=self.client_address[0])
            if failures["count"] >= MAX_FAILURES:
                failures["until"] = time.monotonic() + LOCKOUT
                security("lockout", source="web", seconds=LOCKOUT)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="FieldGate"')
        self.end_headers()
        return False

    def reply(self, body, code=200):
        page = PAGE.format(version=html.escape(cfg["device"]["version"]),
                           serial=html.escape(cfg["device"]["serial"]), body=body)
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        self.wfile.write(page.encode())

    def do_GET(self):
        if not self.authorized():
            return
        url = urlparse(self.path)
        if url.path == "/":
            mb = ModbusTcpClient("127.0.0.1", port=int(cfg["modbus"]["port"]))
            ir = mb.read_input_registers(0, 3, slave=1).registers
            hr = mb.read_holding_registers(0, 2, slave=1).registers
            mb.close()
            self.reply(f"<p>Temperature {ir[0] / 10} &deg;C, setpoint "
                       f"{hr[0] / 10} &deg;C, pressure {ir[2]} mbar</p>")
        elif url.path == "/diag":
            host = parse_qs(url.query).get("host", [""])[0]
            out = ""
            if host:
                try:
                    address = str(ipaddress.ip_address(host))   # only an IP address
                    result = subprocess.run(["ping", "-c", "1", "-W", "1", address],
                                            capture_output=True, text=True, timeout=5)
                    out = result.stdout + result.stderr
                except ValueError:
                    out = "Please enter an IP address."
            self.reply('<form>Ping host: <input name="host">'
                       f'<input type="submit"></form><pre>{html.escape(out)}</pre>')
        elif url.path == "/config":
            rows = "".join(f"<tr><td>{html.escape(s)}.{html.escape(k)}</td>"
                           f"<td>{html.escape(v)}</td></tr>"
                           for s in cfg.sections() for k, v in cfg[s].items())
            self.reply(f"<table>{rows}</table>")
        else:
            self.reply("<p>Not found</p>", 404)


server = ThreadingHTTPServer(("0.0.0.0", int(cfg["web"]["port"])), Handler)
tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_cert_chain(os.path.join(cfg["device"]["state_dir"], "tls", "device.crt"),
                    os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "device.key"))
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
