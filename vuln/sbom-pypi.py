"""Prints the Python packages of a CycloneDX SBOM as pinned requirements."""
import json, sys

sbom = json.load(open(sys.argv[1]))
pins = {f"{c['name']}=={c['version']}" for c in sbom["components"]
        if c.get("purl", "").startswith("pkg:pypi/")}
print("\n".join(sorted(pins)))
