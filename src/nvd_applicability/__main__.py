"""python -m nvd_applicability --inventory NAMES FEED...: the CVEs of NVD feed files that make inventory names
vulnerable, one tab-separated line per match: CVE id, CPE name, criteria. Exit status 0 (whether or not anything
matched), 2 for an unreadable or invalid input."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterator
from typing import Any

from ._evaluate import scan
from ._feeds import read_feed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m nvd_applicability", description=__doc__)
    parser.add_argument("feeds", nargs="+", help="NVD CVE JSON 2.0 feed files (.json or .json.gz) or API responses")
    parser.add_argument("--inventory", required=True, help="a file with one CPE name per line ('-' for stdin)")
    parser.add_argument("--ignore-platforms", action="store_true", help="require_platforms=False")
    parser.add_argument("--overlap", action="store_true", help='match="overlap" (as NVD\'s cpeName API)')
    args = parser.parse_args(argv)
    current = args.inventory
    try:
        source = sys.stdin if args.inventory == "-" else open(args.inventory, encoding="utf-8-sig")
        with source:
            lines = [line.strip() for line in source]
        names = [line for line in lines if line and not line.startswith("#")]

        def records() -> Iterator[dict[str, Any]]:
            nonlocal current
            for path in args.feeds:
                current = path
                yield from read_feed(path)

        matches = scan(
            records(),
            names,
            require_platforms=not args.ignore_platforms,
            match="overlap" if args.overlap else "superset",
        )
        current = args.inventory
        for cve_id, m in matches:
            print(f"{cve_id}\t{m.name}\t{m.criteria}")
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away (e.g. | head): stop quietly.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (OSError, EOFError, ValueError) as error:
        print(f"{parser.prog}: {current}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
