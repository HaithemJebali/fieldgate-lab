"""Collects the technical documentation evidence for one FieldGate release
and checks that it is complete and consistent.
techfile.py OUTDIR      (run after ci/pipeline.sh all)"""
import hashlib, json, pathlib, re, shutil, sys
import xml.etree.ElementTree as ET
import yaml

root = pathlib.Path(__file__).resolve().parent.parent
build = root / "image" / "build"
conf = (root / "image/overlay/etc/fieldgate/fieldgate.conf").read_text()
version = re.search(r"^version = (.+)$", conf, re.M).group(1)
out = pathlib.Path(sys.argv[1]) / f"fieldgate-{version}"
out.mkdir(parents=True, exist_ok=True)
problems = []

def check(ok, text):
    print(("ok      " if ok else "MISSING ") + text)
    if not ok:
        problems.append(text)

# 1. the release: bundle, root hash, SBOM and VEX belong together
bundle = build / f"fieldgate-{version}.raucb"
roothash = re.search(r"Root hash:\s+(\w+)", (build / "verity.txt").read_text()).group(1)
sbom = json.loads((build / "sbom.cdx.json").read_text())
sbom_hash = next((p["value"] for p in sbom["metadata"].get("properties", [])
                  if p["name"] == "fieldgate:verity-roothash"), None)
check(bundle.exists(), f"update bundle {bundle.name}")
check(sbom_hash == roothash, f"SBOM describes root file system {roothash[:16]}...")
check(sbom["metadata"]["component"]["version"] == version, f"SBOM version {version}")
vex = json.loads((build / "vex.cdx.json").read_text())
check(all(a["ref"].startswith(f"urn:cdx:{sbom['serialNumber'][9:]}/")
          for v in vex["vulnerabilities"] for a in v["affects"]), "VEX refers to this SBOM")

# 2. risk assessment: threats -> requirements -> passed tests
threats = {t["id"]: t for t in yaml.safe_load((root / "threatmodel/threats.yaml").read_text())}
reqs = yaml.safe_load((root / "threatmodel/requirements.yaml").read_text())
junit = ET.parse(build / "evidence/test-report.xml").getroot()
passed = {tc.get("name") for tc in junit.iter("testcase")
          if not list(tc.findall("failure")) + list(tc.findall("error")) + list(tc.findall("skipped"))}
for r in reqs:
    check(r["test"] in passed, f"{r['id']} tested and passed ({r['test']})")
covered = {t for r in reqs for t in r["threats"]}
for tid, t in threats.items():
    if t["likelihood"] * t["impact"] >= 6:
        check(tid in covered or "accepted" in t,
              f"{tid} ({t['likelihood'] * t['impact']}) has a requirement or an accepted risk")

# 3. the documents of the technical file
lines = [f"# Security requirements and evidence - FieldGate {version}", "",
         "| Requirement | CRA Annex I | IEC 62443-4-2 | Threats | Test | Result |",
         "|---|---|---|---|---|---|"]
for r in reqs:
    lines.append(f"| {r['id']} {r['text']} | {r['cra']} | {r['iec62443']} | "
                 f"{', '.join(r['threats'])} | `{r['test']}` | "
                 f"{'passed' if r['test'] in passed else 'NOT PASSED'} |")
lines += ["", "## Accepted risks", ""]
lines += [f"- {tid} {t['threat']}: {t['accepted']}" for tid, t in threats.items() if "accepted" in t]
(out / "requirements-evidence.md").write_text("\n".join(lines) + "\n")
files = {"sbom.cdx.json": build / "sbom.cdx.json", "vex.cdx.json": build / "vex.cdx.json",
         "test-report.xml": build / "evidence/test-report.xml",
         "threats.yaml": root / "threatmodel/threats.yaml",
         "requirements.yaml": root / "threatmodel/requirements.yaml",
         "verity.txt": build / "verity.txt"}
for p in (root / "psirt/advisories").glob("*.json"):
    files[f"advisories/{p.name}"] = p
for p in (root / "compliance").glob("*.md"):
    files[p.name] = p
for name in ("declaration-of-conformity.md", "security-manual.md", "support-period.md"):
    check((root / "compliance" / name).exists(), f"document {name}")
for name, src in files.items():
    (out / name).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src, out / name)
(out / "release.txt").write_text(
    f"product: FieldGate\nversion: {version}\nverity root hash: {roothash}\n"
    f"bundle: {bundle.name} sha256 {hashlib.sha256(bundle.read_bytes()).hexdigest()}\n")
manifest = {name: hashlib.sha256((out / name).read_bytes()).hexdigest()
            for name in sorted([*files, "requirements-evidence.md", "release.txt"])}
(out / "SHA256SUMS").write_text("".join(f"{h}  {n}\n" for n, h in manifest.items()))
print(f"{len(problems)} problems; technical file in {out}")
sys.exit(1 if problems else 0)
