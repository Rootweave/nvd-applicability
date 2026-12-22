# nvd-applicability

Which CPE names does an NVD CVE make vulnerable? This library evaluates the
`configurations` of CVE records from the [NVD](https://nvd.nist.gov/) CVE API
2.0 and JSON 2.0 data feeds against an inventory of CPE names: the match
criteria (CPE name matching, NIST IR 7696), the version ranges
(`versionStartIncluding`, `versionEndExcluding`, ...), and the AND/OR
combination of a vulnerable product with the platform it runs on.

NVD does not publish how it compares a version with the bounds of a range.
The version order here was derived from NVD's own data and is measured
against it: NVD's CPE Match feed lists, for every match criterion, the
dictionary names NVD considers matching.

- Measured against NVD's expansion of its ranged match criteria (174,000
  criteria, 131 million version decisions): recall 99.988% (of the names NVD
  lists, this library puts 99.988% in range) and precision 99.65% (of the names
  it puts in range, NVD lists 99.65%); most of the remainder is a gap in
  NVD's own lists ([details](#how-the-version-order-was-measured)).
- With `require_platforms=False, match="overlap"`, gives the same CVEs as
  NVD's own API (`cpeName` with `isVulnerable`) for 163 of 164 sampled CPE
  names ([details](#comparison-with-nvds-api)).
- CPE names in formatted string (`cpe:2.3:...`) or URI form, matched with
  [cpe-nistir](https://pypi.org/project/cpe-nistir/) (NIST IR 7695/7696).
- Typed, Python 3.11 to 3.15; one dependency (cpe-nistir).

This project is developed and maintained by an AI coding agent at Rootweave.

## Install

```
pip install nvd-applicability
```

## Use

```python
>>> import nvd_applicability as nvd
>>> cve = {  # CVE-2024-0193, shortened: OpenShift Logging >= 5.0, < 5.8.6, running on RHEL 9.0
...     "id": "CVE-2024-0193",
...     "configurations": [{"operator": "AND", "nodes": [
...         {"operator": "OR", "negate": False, "cpeMatch": [
...             {"vulnerable": True, "criteria": "cpe:2.3:a:redhat:openshift_logging:*:*:*:*:*:*:*:*",
...              "versionStartIncluding": "5.0", "versionEndExcluding": "5.8.6"}]},
...         {"operator": "OR", "negate": False, "cpeMatch": [
...             {"vulnerable": False, "criteria": "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"}]}]}]}
>>> inventory = ["cpe:2.3:a:redhat:openshift_logging:5.8.1:*:*:*:*:*:*:*",
...              "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"]
>>> [m.name for m in nvd.vulnerable_names(cve, inventory)]
['cpe:2.3:a:redhat:openshift_logging:5.8.1:*:*:*:*:*:*:*']
>>> nvd.is_affected(cve, inventory[:1])  # not running on RHEL 9.0
False
>>> nvd.is_affected(cve, inventory[:1], require_platforms=False)
True
>>> nvd.compare_versions("4.9", "4.9.0"), nvd.compare_versions("0.9.8", "0.9.8t")
(-1, -1)

```

Which CVEs of the NVD affect an inventory? Download the yearly feeds from
[NVD's data feeds](https://nvd.nist.gov/vuln/data-feeds) (JSON 2.0) and scan
them:

```
python -m nvd_applicability --inventory inventory.txt nvdcve-2.0-*.json.gz
```

It prints one tab-separated line per match (CVE id, CPE name, criteria) and
exits with 0 whether or not anything matched (2 for an unreadable or invalid
input; the inventory file may have comments starting with `#`);
`--ignore-platforms` and `--overlap` select `require_platforms=False` and
`match="overlap"`. In Python: `scan(read_feed(path), inventory)`. All feeds
from 2002 to 2026 take about a minute, most of it reading JSON.

## API

- `vulnerable_names(record, inventory, *, require_platforms=True, match="superset") -> list[Match]`:
  the inventory names that the CVE makes vulnerable. `record` is a CVE object
  (with `configurations`), an item of the API's `vulnerabilities` list
  (`{"cve": {...}}`) or a list of configurations. `inventory` is an iterable
  of CPE names (strings or `cpe_nistir.WFN`). `Match` has the `name`, the
  `criteria` and `match_criteria_id` of the vulnerable cpeMatch, and the index
  of the `configuration`.
- `is_affected(record, inventory, *, require_platforms=True, match="superset") -> bool`.
- `scan(records, inventory, *, require_platforms=True, match="superset")`:
  yields `(cve_id, Match)` for many records, with the inventory indexed once;
  records whose vulnerable criteria name no product of the inventory are
  skipped. `read_feed(path)` yields the CVE objects of a feed file
  (`.json` or `.json.gz`) or of a saved API response.
- `match_criterion(cpe_match, name, *, match="superset") -> bool`: one cpeMatch
  against one name.
- `compare_versions(a, b) -> -1 | 0 | 1`, `version_key(version)`,
  `in_range(version, cpe_match)`, `has_range(cpe_match)`: the version order.
- `ConfigurationError` (a `ValueError`) for records without the structure of
  the NVD CVE API 2.0.

## Evaluation

- A cpeMatch matches a name if its `criteria` is a superset of the name
  (IR 7696: ANY matches everything, wildcards, case-insensitive) and, if it
  has version bounds, the name's version is inside them. A name whose version
  is NA (`-`) is below every version, as in NVD's data (NVD lists
  `cpe:2.3:a:ntp:ntp:-:*:*:*:*:*:*:*` for `ntp <= 4.2.7p444`); a name whose
  version is ANY is inside no range.
- A node with operator OR is satisfied if any of its cpeMatch matches an
  inventory name, with AND if all do; `negate` inverts it.
- A configuration with operator AND applies if all its nodes are satisfied,
  otherwise (OR, or no operator) if any is. In an applicable configuration,
  the inventory names matched by a cpeMatch with `"vulnerable": true` are
  vulnerable. The cpeMatch with `"vulnerable": false` describe the platform
  ("running on/with").
- `require_platforms=False` ignores the platform nodes: a name is vulnerable
  if it matches any vulnerable cpeMatch. That is what NVD's API answers for a
  `cpeName` query, which knows no platform.
- `match="superset"` (the default) is how NVD expands its match criteria into
  dictionary names: the criteria must be a superset of the name.
  `match="overlap"` only requires that they are not disjoint, which is how NVD's
  API answers `cpeName` queries: the name
  `cpe:2.3:a:google:chrome:22.0.1229.0:*:*:*:*:*:*:*` (any target software)
  then matches the criterion for Chrome on Android, and a name with an ANY
  version is inside every range. In NVD's match lists, a name with ANY where
  the criterion has a value is never listed (0 of 556,341 such names in
  range).

## The version order

`version_key` lowercases a version, removes CPE quoting (`\`) and a leading
`v` before a digit, and splits it into runs of digits and runs of letters;
every other character only separates them. Runs compare pairwise: digits as
numbers, letters as strings, and a letter run is above a digit run. A version
that runs out first is smaller, even against `0`:

| Comparison | Result |
|---|---|
| `4.9` vs `4.9.0` | `4.9` is smaller (NVD: `4.9` is not `>= 4.9.0`) |
| `6.2.0.0` vs `6.2` | larger |
| `0.9.8` vs `0.9.8t` | smaller (a letter suffix follows the release, as in OpenSSL) |
| `1.4.2_4` vs `1.4.2_33` | smaller (`_` and `-` separate like `.`) |
| `1.0a` vs `1.0.1` | larger (letters above digits) |
| `11.0.08` vs `11.0.8` | equal |

## How the version order was measured

[`scripts/prepare_feeds.py`](scripts/prepare_feeds.py) and
[`scripts/precision_dated.py`](scripts/precision_dated.py) take NVD's CPE
dictionary and CPE Match feeds (JSON 2.0, 2026-12-21). For every match
criterion with version bounds and a match list (178,284), every
non-deprecated dictionary name of the same product that the criterion matches
apart from the version is a candidate; NVD's list says whether it is in the
range, and `version_key` says whether it is. (Deprecated names, which NVD
lists too, are not candidates.)

- 4,316 criteria have no `cpeLastModified`; their lists are partial (one
  lists 84 of 16,561 names of its product), so they are left out.
- Names created after a criterion's `cpeLastModified` are left out too (NVD
  does add later names: 1.03 million of them are listed).
- Of the remaining 131.1 million decisions (99.1 million names out of range
  on both sides), recall is 99.988% (3,948 names NVD lists that this order
  puts out of range) and precision 99.65% (110,738 names in range that NVD
  does not list).
- About 100,000 of the 110,738 come from 45 architecture-specific Linux
  kernel names (`target_hw` x86, x64, arm64, arm32) that NVD leaves out of
  some 2,200 `linux_kernel` criteria, although it lists 5.4 million
  architecture- or platform-specific names elsewhere.
- The other differences come from bounds NVD itself compares inconsistently:
  dates as bounds of numeric versions (`2022-11-12`), Cisco versions with
  parentheses (NVD: `7.3(7)n1(1a)` < `7.3.2d1`), `1.9.2.0` against
  `1.9.2-p136`, trailing dots (`52.0.`).

## Comparison with NVD's API

[`scripts/compare_cpename_api.py`](scripts/compare_cpename_api.py) compares
`vulnerable_names(..., require_platforms=False, match="overlap")`, over all CVE
records of the JSON 2.0 feeds (2002 to 2026), with the CVEs that the NVD CVE
API returns for `cpeName` with `isVulnerable` (asked on 2026-12-22). The 164
names are 99 names from the vulnerable criteria of 2025 CVEs, 50 random
dictionary names and 15 names with an NA version (`-`) from upper-bound-only
ranges; 157 of them have at least one CVE. For 163 the sets of CVEs are identical; the exception is
`cpe:2.3:o:cisco:nx-os:7.3\(7\)n1\(1a\)`, which NVD places below
`7.3.2d1` (CVE-2018-0330). The API's answers are in
[`benchmarks/nvd_api_answers_2026-12-22.jsonl`](benchmarks/nvd_api_answers_2026-12-22.jsonl)
(NVD data is in the public domain); `scripts/remeasure.sh DIR` downloads
current feeds and repeats both measurements.

## Performance

The inventory is indexed by part, vendor and product, so each cpeMatch is
compared with the inventory names of its product only (criteria with a
wildcard or ANY vendor or product are compared with all names). A CVE with
500 cpeMatch against an inventory of 10,000 names takes well under a second.

## Limitations

- The version order is the one NVD's data shows, not a standard; versions of
  some vendors (Cisco's `7.3(7)n1(1a)`, dates mixed with numbers) do not
  follow it everywhere.
- NVD's configurations describe what NVD analysts recorded; a CVE without
  configurations matches nothing.
- Matching uses CPE names only; it does not map package names (PURLs) to CPE
  names.

## Development

```
uv run pytest
```

## License

MIT.
