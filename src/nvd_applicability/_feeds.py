"""Reading NVD CVE JSON 2.0 feed files and API responses."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ._evaluate import ConfigurationError


def read_feed(path: str | Path) -> Iterator[dict[str, Any]]:
    """The CVE objects of an NVD CVE JSON 2.0 feed file (nvdcve-2.0-*.json or .json.gz; gzip is detected by its
    content) or a saved CVE API 2.0 response: the "cve" of each item of its "vulnerabilities" list."""
    path = Path(path)
    with open(path, "rb") as raw:
        gzipped = raw.read(2) == b"\x1f\x8b"
    with gzip.open(path, "rt", encoding="utf-8") if gzipped else open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ConfigurationError(f"{path}: not an NVD CVE feed or API response (no 'vulnerabilities' list)")
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
            raise ConfigurationError(f"{path}: a 'vulnerabilities' item without 'cve'")
        yield item["cve"]
