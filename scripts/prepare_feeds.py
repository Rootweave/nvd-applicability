"""Prepares the inputs of precision_dated.py from the NVD JSON 2.0 feeds (https://nvd.nist.gov/vuln/data-feeds):
curl -O https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz
curl -O https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0.tar.gz
python3 -I scripts/prepare_feeds.py DIR      (writes DIR/dictionary_dated.tsv and DIR/ranged_dated.jsonl)
"""

import json
import sys
import tarfile

DIR = sys.argv[1]
with tarfile.open(f"{DIR}/nvdcpe-2.0.tar.gz") as tar, open(f"{DIR}/dictionary_dated.tsv", "w") as out:
    for member in tar:
        if member.isfile():
            for p in json.load(tar.extractfile(member))["products"]:
                c = p["cpe"]
                if not c.get("deprecated"):
                    out.write(c["cpeName"] + "\t" + c["created"] + "\n")
with tarfile.open(f"{DIR}/nvdcpematch-2.0.tar.gz") as tar, open(f"{DIR}/ranged_dated.jsonl", "w") as out:
    for member in tar:
        if member.isfile():
            for item in json.load(tar.extractfile(member))["matchStrings"]:
                m = item["matchString"]
                if any(k.startswith("version") for k in m) and m.get("matches"):
                    keep = {
                        k: v
                        for k, v in m.items()
                        if k.startswith("version") or k in ("criteria", "created", "lastModified", "cpeLastModified")
                    }
                    keep["matches"] = [x["cpeName"] for x in m["matches"]]
                    out.write(json.dumps(keep) + "\n")
