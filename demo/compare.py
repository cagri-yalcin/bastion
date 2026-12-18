"""Compare two Bastion reports and fail if the hardened one is not clearly better."""

import json
import sys

before, after = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:3])
b = {r["id"]: r["status"] for r in before["results"]}
a = {r["id"]: r["status"] for r in after["results"]}

print(f"weak server:     {before['score']:>3}/100  grade {before['grade']}  ({before['summary']['fail']} failed)")
print(f"hardened server: {after['score']:>3}/100  grade {after['grade']}  ({after['summary']['fail']} failed)")
print()
fixed = sorted(i for i in b if b[i] == "fail" and a.get(i) == "pass")
still = sorted(i for i in b if b[i] == "fail" and a.get(i) == "fail")
new = sorted(i for i in a if a[i] == "fail" and b.get(i) != "fail")
print(f"fixed ({len(fixed)}): {', '.join(fixed)}")
print(f"still failing ({len(still)}): {', '.join(still) or '-'}")
print(f"new failures ({len(new)}): {', '.join(new) or '-'}")

if new or after["score"] < 90 or after["score"] <= before["score"]:
    sys.exit("hardened image is not clearly better")
