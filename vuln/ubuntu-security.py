"""Lists the Ubuntu packages of a CycloneDX SBOM for which the Ubuntu
security pocket has a newer version: ubuntu-security.py SBOM [RELEASE]"""
import json, lzma, sys, urllib.request
from debian.deb822 import Packages
from debian.debian_support import Version

release = sys.argv[2] if len(sys.argv) > 2 else "noble"
sbom = json.load(open(sys.argv[1]))
installed = {c["name"]: c["version"] for c in sbom["components"]
             if c.get("purl", "").startswith("pkg:deb/ubuntu/")}

fixed = {}                                   # package -> newest security version
for component in ("main", "universe"):
    url = (f"http://archive.ubuntu.com/ubuntu/dists/{release}-security/"
           f"{component}/binary-amd64/Packages.xz")
    text = lzma.decompress(urllib.request.urlopen(url).read()).decode()
    for p in Packages.iter_paragraphs(text.splitlines(), use_apt_pkg=False):
        name, version = p["Package"], p["Version"]
        if name not in fixed or Version(version) > Version(fixed[name]):
            fixed[name] = version

outdated = sorted(n for n, v in installed.items()
                  if n in fixed and Version(fixed[n]) > Version(v))
for name in outdated:
    print(f"{name:34} {installed[name]:28} -> {fixed[name]}")
print(f"{len(outdated)} of {len(installed)} packages have security updates in {release}-security")
