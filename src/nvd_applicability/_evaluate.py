"""Evaluating the configurations of an NVD CVE record against an inventory of CPE names."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, cast

import cpe_nistir
from cpe_nistir import ANY, NA, WFN

from ._versions import has_range, in_range


class ConfigurationError(ValueError):
    """A CVE record or configuration that does not have the structure of the NVD CVE API 2.0."""


@lru_cache(maxsize=65536)
def _parse(name: str) -> WFN:
    return cpe_nistir.parse(name)


def _wfn(name: str | WFN) -> WFN:
    if isinstance(name, WFN):
        return name
    if isinstance(name, str):
        return _parse(name)
    raise TypeError(f"a CPE name is a string or a cpe_nistir.WFN, not {type(name).__name__}")


def match_criterion(cpe_match: Mapping[str, Any], name: str | WFN) -> bool:
    """Whether a CPE name matches a cpeMatch: its criteria is a superset of the name (NIST IR 7696) and, if the
    cpeMatch has version bounds, the name's version is inside them. A version of NA ("-") is below every version, as
    in NVD's data; a version of ANY is inside no range."""
    if not isinstance(cpe_match, Mapping):
        raise ConfigurationError(f"a cpeMatch is an object: {cpe_match!r}")
    criteria = cpe_match.get("criteria")
    if not isinstance(criteria, str):
        raise ConfigurationError(f"a cpeMatch has a criteria string: {cpe_match!r}")
    target = _wfn(name)
    if not cpe_nistir.is_superset(_parse(criteria), target):
        return False
    if not has_range(cpe_match):
        return True
    version = target.version
    if version is ANY:
        return False
    return in_range("" if version is NA else str(version), cpe_match)


@dataclass(frozen=True)
class Match:
    """An inventory name that a vulnerable cpeMatch of an applicable configuration matches."""

    name: str
    criteria: str
    match_criteria_id: str | None
    configuration: int


def _configurations(record: Mapping[str, Any] | Sequence[Mapping[str, Any]]) -> Sequence[Mapping[str, Any]]:
    if isinstance(record, Mapping):
        if "cve" in record and isinstance(record["cve"], Mapping):
            record = record["cve"]
        if "configurations" not in record and "vulnerabilities" in record:
            raise ConfigurationError("pass one CVE (an item of 'vulnerabilities'), not the whole API response or feed")
        configurations = record.get("configurations", [])
    else:
        configurations = record
    if not _is_list(configurations):
        raise ConfigurationError("configurations is a list")
    for c in configurations:
        if not isinstance(c, Mapping) or not _is_list(c.get("nodes")):
            raise ConfigurationError(f"a configuration has a list of nodes: {c!r}")
        for node in c["nodes"]:
            if not isinstance(node, Mapping) or not _is_list(node.get("cpeMatch")):
                raise ConfigurationError(f"a node has a list of cpeMatch: {node!r}")
    return cast("Sequence[Mapping[str, Any]]", configurations)


def _is_list(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))


class _Inventory:
    """Inventory names indexed by (part, vendor, product), lowercased, for criteria that name all three."""

    def __init__(self, names: list[tuple[str, WFN]]) -> None:
        self.names = names
        self.index: dict[tuple[object, ...], list[tuple[str, WFN]]] = {}
        for text, w in names:
            self.index.setdefault(_product_key(w), []).append((text, w))

    def candidates(self, criteria: WFN) -> list[tuple[str, WFN]]:
        values = (criteria.part, criteria.vendor, criteria.product)
        if any(v is ANY or (isinstance(v, str) and _has_wildcards(v)) for v in values):
            return self.names
        return self.index.get(_product_key(criteria), [])


def _has_wildcards(value: str) -> bool:
    i = 0
    while i < len(value):
        if value[i] == "\\":
            i += 2
            continue
        if value[i] in "*?":
            return True
        i += 1
    return False


def _product_key(w: WFN) -> tuple[object, ...]:
    return tuple(v.lower() if isinstance(v, str) else v for v in (w.part, w.vendor, w.product))


def _flag(obj: Mapping[str, Any], key: str) -> bool:
    value = obj.get(key, False)
    if not isinstance(value, bool):
        raise ConfigurationError(f"{key} is true or false, not {value!r}")
    return value


def _node(node: Mapping[str, Any], inventory: _Inventory) -> tuple[bool, list[tuple[str, Mapping[str, Any]]]]:
    """Whether a node is satisfied, and the (name, cpeMatch) pairs of its vulnerable matches."""
    matches = node["cpeMatch"]
    operator = node.get("operator", "OR")
    if operator not in ("AND", "OR"):
        raise ConfigurationError(f"a node operator is AND or OR, not {operator!r}")
    found: list[tuple[str, Mapping[str, Any]]] = []
    satisfied = []
    for m in matches:
        if not isinstance(m, Mapping):
            raise ConfigurationError(f"a cpeMatch is an object: {m!r}")
        criteria = m.get("criteria")
        if not isinstance(criteria, str):
            raise ConfigurationError(f"a cpeMatch has a criteria string: {m!r}")
        names = [text for text, w in inventory.candidates(_parse(criteria)) if match_criterion(m, w)]
        satisfied.append(bool(names))
        if _flag(m, "vulnerable"):
            found += [(n, m) for n in names]
    result = all(satisfied) if operator == "AND" else any(satisfied)
    if _flag(node, "negate"):
        return not result, []
    return result, found


def vulnerable_names(
    record: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    inventory: Iterable[str | WFN],
    *,
    require_platforms: bool = True,
) -> list[Match]:
    """The inventory names that a CVE record makes vulnerable.

    record is a CVE object of the NVD CVE API 2.0 or JSON 2.0 feeds (with "configurations"), an item of its
    "vulnerabilities" list ({"cve": {...}}), or the list of configurations. A configuration applies when its nodes
    are satisfied by the inventory (all of them for operator AND, any for OR or none); in an applicable
    configuration, every inventory name matched by a cpeMatch with "vulnerable": true is reported.

    With require_platforms=False, the other nodes of a configuration ("running on/with" platforms, cpeMatch with
    "vulnerable": false) are not required: a name is reported if it matches any vulnerable cpeMatch. This is what
    the NVD CVE API answers for a cpeName query (isVulnerable), which knows no platform.
    """
    if isinstance(inventory, (str, WFN)):
        raise TypeError("inventory is an iterable of CPE names, not a single name")
    names: list[tuple[str, WFN]] = []
    for item in inventory:
        w = _wfn(item)
        names.append((item if isinstance(item, str) else w.to_fs(), w))
    available = _Inventory(names)
    result: list[Match] = []
    seen = set()
    for index, configuration in enumerate(_configurations(record)):
        operator = configuration.get("operator", "OR")
        if operator not in ("AND", "OR"):
            raise ConfigurationError(f"a configuration operator is AND or OR, not {operator!r}")
        evaluated = [_node(node, available) for node in configuration["nodes"]]
        if _flag(configuration, "negate"):
            continue  # a negated configuration describes what is not affected: it makes no name vulnerable
        if require_platforms:
            applies = all(s for s, _ in evaluated) if operator == "AND" else any(s for s, _ in evaluated)
            if not applies:
                continue
        else:
            evaluated = [(True, found) for _, found in evaluated]
        for satisfied, found in evaluated:
            if not satisfied:
                continue
            for name, m in found:
                key = (name, m.get("criteria"), m.get("matchCriteriaId"), index)
                if key not in seen:
                    seen.add(key)
                    result.append(Match(name, str(m.get("criteria")), m.get("matchCriteriaId"), index))
    return result


def is_affected(
    record: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    inventory: Iterable[str | WFN],
    *,
    require_platforms: bool = True,
) -> bool:
    """Whether a CVE record makes any inventory name vulnerable (see vulnerable_names)."""
    return bool(vulnerable_names(record, inventory, require_platforms=require_platforms))
