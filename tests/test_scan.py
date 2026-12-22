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


# Regressions from the 0.2.0 review.
def test_scan_with_quoted_colons_and_backslashes() -> None:
    perl = cve("CVE-2007-4829", {"vulnerable": True,
        "criteria": "cpe:2.3:a:archive\\:\\:tar_project:archive\\:\\:tar:*:*:*:*:*:perl:*:*"})  # fmt: skip
    name = "cpe:2.3:a:archive\\:\\:tar_project:archive\\:\\:tar:1.30:*:*:*:*:perl:*:*"
    assert [c for c, _ in nvd.scan([perl], [name])] == ["CVE-2007-4829"]
    wildcard = cve("CVE-W", {"vulnerable": True, "criteria": "cpe:2.3:a:foo\\\\*:baz:1.0:*:*:*:*:*:*:*"})
    assert [c for c, _ in nvd.scan([wildcard], ["cpe:2.3:a:foo\\\\bar:baz:1.0:*:*:*:*:*:*:*"])] == ["CVE-W"]


@pytest.mark.parametrize(
    "record",
    [
        {"id": "X", "configurations": {"a": 1}},
        {"id": "X", "configurations": [{"nodes": "x"}]},
        {"id": "X", "configurations": [{"nodes": [{"cpeMatch": {"a": 1}}]}]},
        {
            "id": "X",
            "configurations": [
                {"nodes": [{"cpeMatch": [{"vulnerable": "true", "criteria": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"}]}]}
            ],
        },
        {"resultsPerPage": 1, "vulnerabilities": []},
    ],
)
def test_scan_reports_malformed_records_like_vulnerable_names(record: dict) -> None:
    with pytest.raises(ConfigurationError):
        list(nvd.scan([record], ["cpe:2.3:a:vim:vim:8.2:*:*:*:*:*:*:*"]))


def test_cli_errors_and_details(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    feed = tmp_path / "feed.json"  # gzip detected by content, whatever the name
    with gzip.open(feed, "wt", encoding="utf-8") as f:
        json.dump({"vulnerabilities": [{"cve": r} for r in RECORDS]}, f)
    inventory = tmp_path / "inventory.txt"
    inventory.write_text("\ufeffcpe:2.3:a:vim:vim:8.2:*:*:*:*:*:*:*\n   # indented comment\n", encoding="utf-8")
    assert main(["--inventory", str(inventory), str(feed)]) == 0
    assert [line.split("\t")[0] for line in capsys.readouterr().out.splitlines()] == ["CVE-1", "CVE-3"]
    assert main(["--inventory", str(tmp_path / "missing.txt"), str(feed)]) == 2
    assert "missing.txt" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["--inventory", str(inventory), str(bad)]) == 2
    assert "bad.json" in capsys.readouterr().err
    inventory.write_text("not a cpe\n")
    assert main(["--inventory", str(inventory), str(feed)]) == 2
