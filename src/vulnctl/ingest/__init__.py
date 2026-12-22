"""Ingest layer: one parser module per input type, all returning ``list[Finding]``."""

from __future__ import annotations

import json
import re
from typing import Any


class IngestError(Exception):
    """Malformed input file: a hard error with an actionable message (CLAUDE.md rule 3)."""


def load_json(text: str, origin: str) -> Any:
    """Parse an input file's JSON, rejecting text that no later stage could encode.

    JSON can escape half of a surrogate pair (``"\\ud800"``). Python accepts it,
    but such a string can't be cached, sent, or printed.

    Raises:
        IngestError: on invalid JSON or an unpaired surrogate.
    """
    try:
        data = json.loads(text)
        if re.search(r"\\u[dD][89a-fA-F]", text):  # only then is the check worth its cost
            json.dumps(data, ensure_ascii=False).encode()
    except UnicodeEncodeError as exc:
        raise IngestError(
            f"{origin}: contains an invalid Unicode escape (unpaired surrogate)"
        ) from exc
    except (ValueError, RecursionError) as exc:
        raise IngestError(f"{origin}: not valid JSON ({exc})") from exc
    return data
