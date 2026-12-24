"""Lists selected packages and versions from a dpkg status file."""
import re, sys

wanted = sys.argv[2:]
for block in open(sys.argv[1]).read().split("\n\n"):
    name = re.search(r"^Package: (.*)$", block, re.M)
    version = re.search(r"^Version: (.*)$", block, re.M)
    if name and (not wanted or name.group(1) in wanted):
        print(f"{name.group(1):32} {version.group(1)}")
