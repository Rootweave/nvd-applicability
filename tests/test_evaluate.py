from __future__ import annotations

import pytest

import nvd_applicability as nvd
from nvd_applicability import ConfigurationError, Match

# CVE-2024-0193 (shortened): OpenShift Logging 5.0 <= v < 5.8.6, running on RHEL 9.0.
RUNNING_ON = {
    "id": "CVE-2024-0193",
    "configurations": [
        {
            "operator": "AND",
            "nodes": [
                {"operator": "OR", "negate": False, "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:redhat:openshift_logging:*:*:*:*:*:*:*:*",
                     "versionStartIncluding": "5.0", "versionEndExcluding": "5.8.6", "matchCriteriaId": "EE6E"},
                ]},
                {"operator": "OR", "negate": False, "cpeMatch": [
                    {"vulnerable": False, "criteria": "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*",
                     "matchCriteriaId": "7F6F"},
                ]},
            ],
        }
    ],
}  # fmt: skip
LOGGING = "cpe:2.3:a:redhat:openshift_logging:5.8.1:*:*:*:*:*:*:*"
RHEL = "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"


def test_running_on_configuration() -> None:
    assert nvd.vulnerable_names(RUNNING_ON, [LOGGING, RHEL]) == [
        Match(LOGGING, RUNNING_ON["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"], "EE6E", 0)
    ]  # noqa: E501
    assert not nvd.is_affected(RUNNING_ON, [LOGGING])  # the platform is required
    assert nvd.is_affected(RUNNING_ON, [LOGGING], require_platforms=False)  # as NVD's cpeName API answers
    assert not nvd.is_affected(RUNNING_ON, [RHEL])  # the platform itself is not vulnerable
    assert not nvd.is_affected(RUNNING_ON, ["cpe:2.3:a:redhat:openshift_logging:5.8.6:*:*:*:*:*:*:*", RHEL])
    # The API's vulnerabilities item and the bare configurations list work too.
    assert nvd.is_affected({"cve": RUNNING_ON}, [LOGGING, RHEL])
    assert nvd.is_affected(RUNNING_ON["configurations"], [LOGGING, RHEL])


def test_single_node_and_exact_criteria() -> None:
    record = {"configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:vim:vim:9.0:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*", "versionEndExcluding": "8.2.1000"},
    ]}]}]}  # fmt: skip
    assert nvd.is_affected(record, ["cpe:2.3:a:vim:vim:9.0:*:*:*:*:*:*:*"])
    assert nvd.is_affected(record, ["cpe:2.3:a:vim:vim:8.1:*:*:*:*:*:*:*"])
    assert nvd.is_affected(record, ["cpe:/a:vim:vim:8.1"])  # URIs work as inventory names
    assert not nvd.is_affected(record, ["cpe:2.3:a:vim:vim:9.1:*:*:*:*:*:*:*"])
    # A name with an ANY version is neither 9.0 nor inside the range.
    assert not nvd.is_affected(record, ["cpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*"])
    # NA ("-") is below every version, as in NVD's data; ANY is inside no range.
    rng = record["configurations"][0]["nodes"][0]["cpeMatch"][1]
    assert nvd.match_criterion(rng, "cpe:2.3:a:vim:vim:-:*:*:*:*:*:*:*")
    assert not nvd.match_criterion({**rng, "versionStartIncluding": "1.0"}, "cpe:2.3:a:vim:vim:-:*:*:*:*:*:*:*")


def test_node_and_and_negate() -> None:
    a, b = "cpe:2.3:a:x:a:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:x:b:1.0:*:*:*:*:*:*:*"
    record = {"configurations": [{"nodes": [{"operator": "AND", "cpeMatch": [
        {"vulnerable": True, "criteria": a}, {"vulnerable": False, "criteria": b}]}]}]}  # fmt: skip
    assert nvd.is_affected(record, [a, b]) and not nvd.is_affected(record, [a])
    negated = {"configurations": [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": a}]},
        {"operator": "OR", "negate": True, "cpeMatch": [{"vulnerable": False, "criteria": b}]}]}]}  # fmt: skip
    assert nvd.is_affected(negated, [a]) and not nvd.is_affected(negated, [a, b])


def test_errors() -> None:
    for bad in [{"configurations": "x"}, {"configurations": [{"nodes": "x"}]},
                {"configurations": [{"operator": "XOR", "nodes": []}]},
                {"configurations": [{"nodes": [{"operator": "XOR", "cpeMatch": []}]}]},
                {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True}]}]}]},
                {"configurations": [{"nodes": ["x"]}]},
                {"configurations": [{"nodes": [{"cpeMatch": "x"}]}]}]:  # fmt: skip
        with pytest.raises(ConfigurationError):
            nvd.vulnerable_names(bad, ["cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        nvd.vulnerable_names(RUNNING_ON, [5])  # type: ignore[list-item]
    assert nvd.vulnerable_names({"id": "CVE-0"}, [LOGGING]) == []


# Regressions from the pre-release review (2026-12-22).
def test_na_version_is_lowest() -> None:
    # CVE-2015-1798: NVD lists cpe:2.3:a:ntp:ntp:-:* for "ntp <= 4.2.7p444".
    record = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:ntp:ntp:*:*:*:*:*:*:*:*",
         "versionEndIncluding": "4.2.7p444"}]}]}]}  # fmt: skip
    assert nvd.is_affected(record, ["cpe:2.3:a:ntp:ntp:-:*:*:*:*:*:*:*"])


def test_negated_configuration_makes_nothing_vulnerable() -> None:
    a = "cpe:2.3:a:x:a:1.0:*:*:*:*:*:*:*"
    record = {"configurations": [{"negate": True, "nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": a}]}]}]}  # fmt: skip
    assert not nvd.is_affected(record, [a]) and not nvd.is_affected(record, [a], require_platforms=False)


def test_input_checks() -> None:
    a = "cpe:2.3:a:x:a:1.0:*:*:*:*:*:*:*"
    for bad in [
        {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": "true", "criteria": a}]}]}]},
        {"configurations": [{"nodes": [{"operator": "OR", "negate": 1, "cpeMatch": [{"criteria": a}]}]}]},
        {"resultsPerPage": 1, "vulnerabilities": [{"cve": {}}]},
    ]:
        with pytest.raises(ConfigurationError):
            nvd.vulnerable_names(bad, [a])
    with pytest.raises(ConfigurationError):
        nvd.match_criterion(["x"], a)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        nvd.vulnerable_names({"configurations": []}, a)


def test_long_digit_runs() -> None:
    assert nvd.compare_versions("1" * 5000, "1" * 4999) == 1
    assert nvd.compare_versions("0001", "1") == 0
    record = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:x:a:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "9" * 5000}]}]}]}  # fmt: skip
    assert nvd.is_affected(record, ["cpe:2.3:a:x:a:1.0:*:*:*:*:*:*:*"])


def test_large_inventory_is_fast() -> None:
    import time

    inventory = [f"cpe:2.3:a:vendor{i % 100}:product{i}:1.{i}:*:*:*:*:*:*:*" for i in range(10_000)]
    matches = [{"vulnerable": True, "criteria": f"cpe:2.3:a:vendor{i % 100}:product{i}:*:*:*:*:*:*:*:*",
                "versionEndExcluding": f"1.{i + 1}"} for i in range(500)]  # fmt: skip
    record = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}]}
    start = time.perf_counter()
    assert len(nvd.vulnerable_names(record, inventory)) == 500
    assert time.perf_counter() - start < 5


def test_overlap_matching_as_the_nvd_api_answers() -> None:
    # CVE-2014-3201: Chrome on Android up to 38.0.2125.101. NVD's match list (superset) has no Chrome name with
    # target_sw ANY, but its API returns the CVE for cpe:2.3:a:google:chrome:22.0.1229.0:*:*:*:*:*:*:*.
    record = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:android:*:*",
         "versionEndIncluding": "38.0.2125.101"}]}]}]}  # fmt: skip
    name = "cpe:2.3:a:google:chrome:22.0.1229.0:*:*:*:*:*:*:*"
    assert not nvd.is_affected(record, [name])
    assert nvd.is_affected(record, [name], match="overlap")
    assert not nvd.is_affected(record, ["cpe:2.3:a:google:chrome:22.0.1229.0:*:*:*:*:ios:*:*"], match="overlap")
    assert nvd.is_affected(record, ["cpe:2.3:a:google:*:*:*:*:*:*:*:*:*"], match="overlap")
    with pytest.raises(ValueError):
        nvd.is_affected(record, [name], match="nope")
