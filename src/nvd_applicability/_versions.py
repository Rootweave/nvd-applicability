"""The version order of NVD's CPE match criteria ranges.

NVD does not publish how it compares the versions of a CPE name with the bounds of a range (versionStartIncluding,
versionEndExcluding, ...). This order was derived from, and is measured against, NVD's own expansion of every ranged
match criterion into dictionary names (the CPE Match feed): see the README for the agreement and the script.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

_TOKEN: Final = re.compile(r"[0-9]+|[a-z]+")


def version_key(version: str) -> tuple[tuple[int, int | str] | tuple[int, int, str], ...]:
    """A sort key: lowercase, without backslashes (CPE quoting) and a leading "v" before a digit; split into runs of
    digits and runs of letters (every other character only separates them); digit runs compare as numbers and
    below letter runs; a version that is a prefix of another is smaller ("4.9" < "4.9.0", "0.9.8" < "0.9.8t")."""
    if not isinstance(version, str):
        raise TypeError(f"a version is a string, not {type(version).__name__}")
    v = version.replace("\\", "").lower()
    if len(v) > 1 and v[0] == "v" and v[1].isdigit():
        v = v[1:]
    # A digit run compares as a number: by its length without leading zeros, then by its digits (no int(), so
    # runs of any length work).
    return tuple((0, len(t.lstrip("0")), t.lstrip("0")) if t[0].isdigit() else (1, t) for t in _TOKEN.findall(v))


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1 as a is below, equal to (in this order) or above b."""
    x, y = version_key(a), version_key(b)
    return (x > y) - (x < y)


_BOUNDS: Final = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def has_range(cpe_match: Mapping[str, object]) -> bool:
    """Whether a cpeMatch has version bounds."""
    return any(b in cpe_match for b in _BOUNDS)


def in_range(version: str, cpe_match: Mapping[str, object]) -> bool:
    """Whether a version is within the bounds of a cpeMatch (true if it has none)."""
    k = version_key(version)
    for bound in _BOUNDS:
        value = cpe_match.get(bound)
        if value is None:
            continue
        if not isinstance(value, str):
            raise TypeError(f"{bound} is a string, not {type(value).__name__}")
        b = version_key(value)
        if (
            (bound == "versionStartIncluding" and k < b)
            or (bound == "versionStartExcluding" and k <= b)
            or (bound == "versionEndIncluding" and k > b)
            or (bound == "versionEndExcluding" and k >= b)
        ):
            return False
    return True
