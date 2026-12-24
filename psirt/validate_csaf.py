"""Validates CSAF 2.0 documents against the OASIS JSON schema (local copy).
validate_csaf.py FILE..."""
import json, pathlib, sys
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from cvss import CVSS3

here = pathlib.Path(__file__).parent / "schema"
schema = json.loads((here / "csaf_json_schema.json").read_text())
registry = Registry()
for name in ("cvss-v2.0.json", "cvss-v3.0.json", "cvss-v3.1.json"):
    doc = json.loads((here / name).read_text())
    # registered under the URL that the CSAF schema uses in its $ref
    registry = registry.with_resource(f"https://www.first.org/cvss/{name}",
                                      Resource.from_contents(doc))
validator = Draft202012Validator(schema, registry=registry)
failed = 0
for f in sys.argv[1:]:
    doc = json.load(open(f))
    errors = sorted(validator.iter_errors(doc), key=lambda e: e.path)
    for e in errors:
        print(f"{f}: {'/'.join(map(str, e.path))}: {e.message}")
    # a mandatory test of CSAF 2.0 ("Invalid CVSS computation"): score matches vector
    for v in doc.get("vulnerabilities", []):
        for score in v.get("scores", []):
            c = score.get("cvss_v3")
            if c and CVSS3(c["vectorString"]).scores()[0] != c["baseScore"]:
                errors.append(c)
                print(f"{f}: baseScore {c['baseScore']} does not match "
                      f"{c['vectorString']} ({CVSS3(c['vectorString']).scores()[0]})")
    print(f"{f}: {'valid' if not errors else f'{len(errors)} errors'}")
    failed += bool(errors)
sys.exit(1 if failed else 0)
