"""Checks a security.txt file against RFC 9116: check_securitytxt.py FILE"""
import sys
from sectxt import Parser

p = Parser(open(sys.argv[1], "rb").read(), is_local=True)
for kind in ("errors", "recommendations", "notifications"):
    for m in getattr(p, kind):
        print(f"{kind[:-1]:15} {m['code']}: {m['message']}")
print("valid" if p.is_valid() else "INVALID")
sys.exit(0 if p.is_valid() else 1)
