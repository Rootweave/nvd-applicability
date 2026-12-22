from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

import nvd_applicability as nvd
from nvd_applicability import ConfigurationError
from nvd_applicability.__main__ import main


def cve(cve_id: str, *matches: dict) -> dict:
    return {"id": cve_id, "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]}


RECORDS = [
    cve("CVE-1", {"vulnerable": True, "criteria": "cpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.0"}),
    cve("CVE-2", {"vulnerable": True, "criteria": "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*"}),
    cve("CVE-3", {"vulnerable": True, "criteria": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}),  # any product
    cve("CVE-4", {"vulnerable": True, "criteria": "cpe:2.3:a:foo\\-bar:baz:*:*:*:*:*:*:*:*"}),
    {"id": "CVE-5"},  # no configurations
]


def test_scan_matches_vulnerable_names() -> None:
    names = ["cpe:2.3:a:vim:vim:8.2:*:*:*:*:*:*:*", "cpe:2.3:a:foo-bar:baz:1:*:*:*:*:*:*:*"]
    found = [(cid, m.name) for cid, m in nvd.scan(RECORDS, names)]
    expected = [(r["id"], m.name) for r in RECORDS for m in nvd.vulnerable_names(r, names)]
    assert found == expected
    assert ("CVE-1", names[0]) in found and ("CVE-3", names[0]) in found and ("CVE-4", names[1]) in found
    assert all(cid != "CVE-2" for cid, _ in found)
    # API items work too; an inventory name with an ANY vendor overlaps every product.
    assert [c for c, _ in nvd.scan([{"cve": RECORDS[1]}], ["cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"], match="overlap")] == [
        "CVE-2"
    ]
    with pytest.raises(ConfigurationError):
        list(nvd.scan(["x"], names))  # type: ignore[list-item]


def test_read_feed_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    feed = tmp_path / "nvdcve-2.0-test.json.gz"
    with gzip.open(feed, "wt", encoding="utf-8") as f:
        json.dump({"format": "NVD_CVE", "vulnerabilities": [{"cve": r} for r in RECORDS]}, f)
    assert [r["id"] for r in nvd.read_feed(feed)] == [r["id"] for r in RECORDS]
    inventory = tmp_path / "inventory.txt"
    inventory.write_text("# inventory\ncpe:2.3:a:vim:vim:8.2:*:*:*:*:*:*:*\n\n")
    assert main(["--inventory", str(inventory), str(feed)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "CVE-1\tcpe:2.3:a:vim:vim:8.2:*:*:*:*:*:*:*\tcpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*"
    assert [line.split("\t")[0] for line in lines] == ["CVE-1", "CVE-3"]
    bad = tmp_path / "bad.json"
    bad.write_text('{"resultsPerPage": 1}')
    with pytest.raises(ConfigurationError):
        list(nvd.read_feed(bad))
