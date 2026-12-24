"""Builds the CSAF provider directory for the Lagerwerk web server:
publish.py OUTDIR   (advisories from advisories/, signed with the PSIRT key)"""
import hashlib, json, os, pathlib, subprocess, sys
from datetime import datetime, timezone
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

BASE = "https://lagerwerk.example/.well-known/csaf"
here = pathlib.Path(__file__).parent
out = pathlib.Path(sys.argv[1]) / ".well-known" / "csaf"
subprocess.run([sys.executable, here / "validate_csaf.py",
                *sorted(map(str, (here / "advisories").glob("*.json")))], check=True)

entries, publishers = [], []
for f in sorted((here / "advisories").glob("*.json")):
    doc = json.loads(f.read_text())
    year = doc["document"]["tracking"]["initial_release_date"][:4]
    target = out / "white" / year / f.name                       # TLP:WHITE only
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(f.read_bytes())
    digest = hashlib.sha512(f.read_bytes()).hexdigest()
    target.with_suffix(".json.sha512").write_text(f"{digest}  {f.name}\n")
    subprocess.run(["gpg", "--batch", "--yes", "--armor", "--detach-sign",
                    "--output", f"{target}.asc", target], check=True)
    entries.append((f"{year}/{f.name}", doc["document"]["tracking"]["current_release_date"]))
    publishers.append(doc["document"]["publisher"])

white = out / "white"
(white / "index.txt").write_text("".join(f"{p}\n" for p, _ in entries))
(white / "changes.csv").write_text("".join(
    f'"{p}","{d}"\n' for p, d in sorted(entries, key=lambda e: e[1], reverse=True)))

fpr = subprocess.run(["gpg", "--batch", "--with-colons", "--fingerprint",
                      "security@lagerwerk.example"], capture_output=True, text=True,
                     check=True).stdout.split("fpr:::::::::")[1].split(":")[0]
metadata = {
    "canonical_url": f"{BASE}/provider-metadata.json",
    "distributions": [{"directory_url": f"{BASE}/white/"}],
    "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    "list_on_CSAF_aggregators": True,
    "metadata_version": "2.0",
    "mirror_on_CSAF_aggregators": True,
    "public_openpgp_keys": [{"fingerprint": fpr,
                             "url": "https://lagerwerk.example/.well-known/psirt-pgp-key.asc"}],
    "publisher": publishers[0],
    "role": "csaf_provider",
}
schemas = here / "schema"
csaf = json.loads((schemas / "csaf_json_schema.json").read_text())
registry = Registry().with_resource(csaf["$id"], Resource.from_contents(csaf))
for name in ("cvss-v2.0.json", "cvss-v3.0.json", "cvss-v3.1.json"):
    registry = registry.with_resource(f"https://www.first.org/cvss/{name}",
        Resource.from_contents(json.loads((schemas / name).read_text())))
provider = json.loads((schemas / "provider_json_schema.json").read_text())
Draft202012Validator(provider, registry=registry).validate(metadata)
(out / "provider-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
for root, _, files in os.walk(out):
    for name in sorted(files):
        print(os.path.relpath(os.path.join(root, name), out.parent.parent))
