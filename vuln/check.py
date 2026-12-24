"""Release check: known vulnerabilities in an SBOM, minus VEX statements.
python3 check.py SBOM [--vex VEX] [--write-vex VEX]   exit 1 on open findings"""
import argparse, json, os, subprocess, sys, tempfile
import yaml

here = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("sbom")
ap.add_argument("--vex", help="CycloneDX VEX with assessed findings")
ap.add_argument("--write-vex", help="write a VEX from decisions.yaml")
args = ap.parse_args()
sbom = json.load(open(args.sbom))

# 1. Python packages: pip-audit (PyPI vulnerability data)
pins = subprocess.run([sys.executable, f"{here}/sbom-pypi.py", args.sbom],
                      capture_output=True, text=True, check=True).stdout
with tempfile.NamedTemporaryFile("w", suffix=".txt") as req:
    req.write(pins)
    req.flush()
    audit = subprocess.run(["pip-audit", "--no-deps", "--disable-pip", "-r", req.name,
                            "-f", "json"], capture_output=True, text=True)
findings = {(d["name"], v["id"]) for d in json.loads(audit.stdout)["dependencies"]
            for v in d.get("vulns", [])}

# 2. Ubuntu packages: newer versions in the security pocket
ubuntu = subprocess.run([sys.executable, f"{here}/ubuntu-security.py", args.sbom],
                        capture_output=True, text=True, check=True).stdout
findings |= {(line.split()[0], "ubuntu-security-update")
             for line in ubuntu.splitlines() if "->" in line}

# 3. Write a VEX document from the decisions, if asked
if args.write_vex:
    decisions = {d["package"]: d for d in yaml.safe_load(open(f"{here}/decisions.yaml"))}
    refs = {c["name"]: c["bom-ref"] for c in sbom["components"]}
    vulns = []
    for package, vid in sorted(findings):
        d = decisions.get(package)
        if d:
            vulns.append({
                "id": vid, "source": {"name": "PyPI / OSV"},
                "analysis": {"state": d["state"], "justification": d["justification"],
                             "detail": d["detail"]},
                "affects": [{"ref": f"urn:cdx:{sbom['serialNumber'][9:]}/1#{refs[package]}"}]})
    vex = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": sbom["metadata"]["component"]},
           "vulnerabilities": vulns}
    json.dump(vex, open(args.write_vex, "w"), indent=2)
    print(f"wrote {args.write_vex}: {len(vulns)} statements")
    args.vex = args.write_vex

# 4. Compare: every finding must be covered by a VEX statement
covered = set()
if args.vex:
    refs = {c["bom-ref"]: c["name"] for c in sbom["components"]}
    for v in json.load(open(args.vex)).get("vulnerabilities", []):
        if v["analysis"]["state"] in ("not_affected", "resolved", "false_positive"):
            for a in v["affects"]:
                covered.add((refs.get(a["ref"].split("#", 1)[1]), v["id"]))
open_findings = sorted(findings - covered)
for package, vid in open_findings:
    print(f"OPEN  {package:24} {vid}")
print(f"{len(findings)} findings, {len(findings & covered)} assessed in VEX, "
      f"{len(open_findings)} open")
sys.exit(1 if open_findings else 0)
