"""Which Ubuntu archive component does each package of the SBOM come from?
Only 'main' has free security maintenance for five years; 'universe' is
covered by Ubuntu Pro (ESM-Apps). components.py SBOM [RELEASE]"""
import json, lzma, sys, urllib.request
from debian.deb822 import Packages

release = sys.argv[2] if len(sys.argv) > 2 else "noble"
sbom = json.load(open(sys.argv[1]))
installed = sorted({c["name"] for c in sbom["components"]
                    if c.get("purl", "").startswith("pkg:deb/ubuntu/")})
component = {}
for comp in ("universe", "main"):                 # main wins if a name is in both
    url = (f"http://archive.ubuntu.com/ubuntu/dists/{release}/{comp}/"
           f"binary-amd64/Packages.xz")
    text = lzma.decompress(urllib.request.urlopen(url).read()).decode()
    for p in Packages.iter_paragraphs(text.splitlines(), use_apt_pkg=False):
        component[p["Package"]] = comp
universe = [n for n in installed if component.get(n) == "universe"]
unknown = [n for n in installed if n not in component]
print(f"{len(installed)} Ubuntu packages: {len(installed) - len(universe) - len(unknown)} main, "
      f"{len(universe)} universe, {len(unknown)} not in the {release} index")
for n in universe:
    print(f"  universe: {n}")
for n in unknown:
    print(f"  not in index: {n}")
