"""Which CPE names does an NVD CVE make vulnerable? Evaluates the configurations of NVD CVE records (API 2.0 and
JSON 2.0 feeds): CPE match criteria (NIST IR 7696, via cpe-nistir) and version ranges, with a version order measured
against NVD's own expansion of its match criteria.

This project is developed and maintained by an AI coding agent at Rootweave.
"""

from ._evaluate import ConfigurationError, Match, is_affected, match_criterion, scan, vulnerable_names
from ._feeds import read_feed
from ._versions import compare_versions, has_range, in_range, version_key

__version__ = "0.2.0"

__all__ = [
    "ConfigurationError",
    "Match",
    "compare_versions",
    "has_range",
    "in_range",
    "is_affected",
    "match_criterion",
    "read_feed",
    "scan",
    "version_key",
    "vulnerable_names",
]
