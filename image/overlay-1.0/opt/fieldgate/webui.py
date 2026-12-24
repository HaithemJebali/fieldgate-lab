#!/opt/fieldgate/venv/bin/python3
"""FieldGate 1.0 - web interface for status, diagnostics and updates."""
import base64, configparser, html, subprocess, tarfile, io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from pymodbus.client import ModbusTcpClient

cfg = configparser.ConfigParser()
cfg.read("/etc/fieldgate/fieldgate.conf")
USER, PASSWORD = cfg["web"]["admin_user"], cfg["web"]["admin_password"]

PAGE = """<html><head><title>FieldGate</title></head><body>
<h1>FieldGate {version}</h1><p>Serial {serial}</p>{body}
<p><a href="/">Status</a> | <a href="/diag">Diagnostics</a> |
<a href="/config">Configuration</a></p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "FieldGate/1.0"

    def authorized(self):
        expected = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        if self.headers.get("Authorization") == "Basic " + expected:
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="FieldGate"')
        self.end_headers()
        return False

    def reply(self, body, code=200):
        page = PAGE.format(version=cfg["device"]["version"],
                           serial=cfg["device"]["serial"], body=body)
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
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
                out = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True,
                                     capture_output=True, text=True).stdout
            self.reply('<form>Ping host: <input name="host">'
                       f'<input type="submit"></form><pre>{out}</pre>')
        elif url.path == "/config":
            rows = "".join(f"<tr><td>{s}.{k}</td><td>{html.escape(v)}</td></tr>"
                           for s in cfg.sections() for k, v in cfg[s].items())
            self.reply(f"<table>{rows}</table>")
        else:
            self.reply("<p>Not found</p>", 404)

    def do_POST(self):
        if not self.authorized():
            return
        if self.path != "/update":
            return self.reply("<p>Not found</p>", 404)
        # firmware update: a tar.gz with an install.sh script
        data = self.rfile.read(int(self.headers["Content-Length"]))
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall("/var/lib/fieldgate/update")
        result = subprocess.run(["sh", "/var/lib/fieldgate/update/install.sh"],
                                capture_output=True, text=True)
        self.reply(f"<pre>{html.escape(result.stdout + result.stderr)}</pre>")


ThreadingHTTPServer(("0.0.0.0", int(cfg["web"]["port"])), Handler).serve_forever()
