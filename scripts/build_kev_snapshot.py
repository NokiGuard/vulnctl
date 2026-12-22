"""Refresh the bundled CISA KEV snapshot.

Writes ``src/vulnctl/data/kev_snapshot.json.gz``: a verbatim gzipped copy of
the feed, whose own ``dateReleased`` dates it. Used offline, and online when
the feed is unreachable. Run from the repo root:

    uv run python scripts/build_kev_snapshot.py
"""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

from build_exploit_index import _fetch, refuse_shrinkage

from vulnctl.adapters.kev import FEED_URL, _reduce_feed

_OUT = Path(__file__).resolve().parent.parent / "src" / "vulnctl" / "data" / "kev_snapshot.json.gz"


def main() -> int:
    body = _fetch(FEED_URL)
    catalog = _reduce_feed(json.loads(body))
    if catalog is None or catalog.date_released is None:
        sys.exit("the KEV feed is not in the expected shape")
    current = (
        _reduce_feed(json.loads(gzip.decompress(_OUT.read_bytes()))) if _OUT.exists() else None
    )
    refuse_shrinkage("KEV entries", len(catalog.entries), len(current.entries) if current else 0)
    _OUT.write_bytes(gzip.compress(body, mtime=0))
    print(f"wrote {_OUT} — {len(catalog.entries):,} CVEs, released {catalog.date_released.date()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
