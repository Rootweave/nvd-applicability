"""Compares vulnerable_names(..., require_platforms=False, match="overlap") with the NVD CVE API answers
for cpeName queries (isVulnerable).

Usage: uv run python -I scripts/compare_cpename_api.py FEEDS_DIR ANSWERS_JSONL
FEEDS_DIR has the NVD JSON 2.0 CVE feeds (nvdcve-2.0-YYYY.json.gz, https://nvd.nist.gov/vuln/data-feeds);
ANSWERS_JSONL has lines {"name": cpeName, "cves": [ids the API returned for cpeName=name&isVulnerable]}.
"""

import collections
import gzip
import json
import sys
from pathlib import Path

import nvd_applicability as nvd

feeds, answers = Path(sys.argv[1]), Path(sys.argv[2])
oracle = [o for o in (json.loads(line) for line in answers.open()) if o["cves"] is not None]
products = {tuple(o["name"].split(":")[3:5]) for o in oracle}
# Only CVEs whose criteria name one of the products (criteria with a wildcard vendor/product are rare; kept too).
records: dict[str, dict] = {}
for path in sorted(feeds.glob("nvdcve-2.0-*.json.gz")):
    for item in json.load(gzip.open(path))["vulnerabilities"]:
        cve = item["cve"]
        crits = [
            m["criteria"].split(":") for c in cve.get("configurations", []) for n in c["nodes"] for m in n["cpeMatch"]
        ]
        if any(tuple(c[3:5]) in products or "*" in c[3:5] for c in crits):
            records[cve["id"]] = cve
by_product = collections.defaultdict(list)
for cve_id, cve in records.items():
    for c in cve.get("configurations", []):
        for n in c["nodes"]:
            for m in n["cpeMatch"]:
                by_product[tuple(m["criteria"].split(":")[3:5])].append(cve_id)
agree = differ = 0
examples = []
for o in oracle:
    name = o["name"]
    candidates = set(by_product[tuple(name.split(":")[3:5])])
    ours = {
        cid for cid in candidates if nvd.is_affected(records[cid], [name], require_platforms=False, match="overlap")
    }
    theirs = set(o["cves"]) & set(records)  # CVEs in the feeds we have
    missing_in_feeds = set(o["cves"]) - set(records)
    if ours == theirs:
        agree += 1
    else:
        differ += 1
        examples.append((name, sorted(ours - theirs)[:5], sorted(theirs - ours)[:5], len(missing_in_feeds)))
print(f"{len(oracle)} names: {agree} identical CVE sets, {differ} different")
for e in examples[:15]:
    print("  ", e)
