# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-22

- `scan(records, inventory)` for many CVE records with the inventory indexed
  once, `read_feed(path)` for NVD JSON 2.0 feed files, and
  `python -m nvd_applicability --inventory FILE FEED...`. Reviewed before
  release: quoted colons in vendor and product names (Perl modules), checks of
  record structure in `scan`, CLI error handling.

## 0.1.0 - 2026-12-22

First release.

- `vulnerable_names`, `is_affected` (with `require_platforms` and `match`:
  `"superset"` as NVD's match lists, `"overlap"` as NVD's API), `match_criterion`.
- The version order of NVD's ranges: `compare_versions`, `version_key`,
  `in_range`, `has_range`, measured against NVD's CPE Match feed.
- Reviewed before release: an NA version is the lowest version (as in NVD's
  data), an inventory index by product, digit runs of any length, stricter
  checks of record structure.
