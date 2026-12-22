#!/bin/sh
# Downloads the current NVD JSON 2.0 feeds into DIR and re-runs both measurements of the README:
# the version order against NVD's match lists, and (if DIR/answers.jsonl exists) the comparison with NVD's API.
# Usage: scripts/remeasure.sh DIR      (about 1.2 GB of downloads, ~6 GB RAM, a few minutes)
set -eu
DIR=$1
mkdir -p "$DIR"
cd "$DIR"
for f in cpe/2.0/nvdcpe-2.0.tar.gz cpematch/2.0/nvdcpematch-2.0.tar.gz; do
  curl -sfL -A nvd-applicability-remeasure -O "https://nvd.nist.gov/feeds/json/$f"
done
year=2002
while [ "$year" -le "$(date -u +%Y)" ]; do
  curl -sfL -A nvd-applicability-remeasure -O "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$year.json.gz" || true
  year=$((year + 1))
done
cd - >/dev/null
python3 -I scripts/prepare_feeds.py "$DIR"
uv run python -I scripts/precision_dated.py "$DIR"
if [ -f "$DIR/answers.jsonl" ]; then
  uv run python -I scripts/compare_cpename_api.py "$DIR" "$DIR/answers.jsonl"
fi
