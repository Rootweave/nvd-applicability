from __future__ import annotations

import pytest

from nvd_applicability import compare_versions, has_range, in_range, version_key


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0", "1.0", 0),
        ("1.2", "1.10", -1),
        ("4.9", "4.9.0", -1),  # a missing segment is below 0 (NVD: 4.9 is not >= 4.9.0)
        ("6.2.0.0", "6.2", 1),
        ("0.9.8", "0.9.8t", -1),  # a letter suffix is above the bare version (OpenSSL)
        ("1.0a", "1.0.1", 1),  # letters above numbers
        ("1.4.2_4", "1.4.2_33", -1),  # _ and - separate like .
        ("2.0.0-beta", "2.0.0-beta2", -1),
        ("v2.0", "2.0", 0),
        ("V2.0", "2.0", 0),
        ("9.6\\(3\\)", "9.6(3)", 0),  # CPE quoting is ignored
        ("11.0.08", "11.0.8", 0),  # numbers compare as numbers
        ("2.06", "2.6.0", -1),
        ("", "0", -1),
    ],
)
def test_compare_versions(a: str, b: str, expected: int) -> None:
    assert compare_versions(a, b) == expected
    assert compare_versions(b, a) == -expected


def test_in_range() -> None:
    m = {"versionStartIncluding": "5.0", "versionEndExcluding": "5.8.6"}
    assert has_range(m) and not has_range({"criteria": "x"})
    assert [in_range(v, m) for v in ["4.9", "5.0", "5.8.5", "5.8.6", "5.10"]] == [False, True, True, False, False]
    m = {"versionStartExcluding": "1.0", "versionEndIncluding": "2.0"}
    assert [in_range(v, m) for v in ["1.0", "1.0.1", "2.0", "2.0.0"]] == [False, True, True, False]
    assert in_range("anything", {})
    with pytest.raises(TypeError):
        in_range("1.0", {"versionEndIncluding": 2})
    with pytest.raises(TypeError):
        version_key(1)  # type: ignore[arg-type]


def test_linear_time() -> None:
    import time

    start = time.perf_counter()
    compare_versions("1." * 200_000, "1." * 200_000 + "a")
    assert time.perf_counter() - start < 2
