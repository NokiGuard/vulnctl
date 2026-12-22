"""Output layer: every formatter consumes the same enriched results + run metadata.

All formatters rank findings with :func:`result_sort_key` so the table, JSON,
SARIF, and Markdown outputs agree on order (FRAMEWORK.md §3.6): decision
severity desc → EPSS desc → CVSS desc, with unavailable scores sorting last.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from vulnctl.models import (
    CvssData,
    Decision,
    EpssData,
    KevData,
    PackageRef,
    RankedResult,
    VersionData,
    distro_source,
    purl_parts,
)

__all__ = [
    "DECISION_STYLE",
    "FIX_DISPLAY_CAP",
    "SEVERITY_STYLE",
    "degradation_groups",
    "display_fixes",
    "filter_results",
    "result_sort_key",
    "short_purl",
]

#: Rich styles shared by the table and explain renderers.
DECISION_STYLE = {
    Decision.ACT: "bold red",
    Decision.ATTEND: "yellow",
    Decision.TRACK_STAR: "cyan",
    Decision.TRACK: "dim",
}
SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
}

#: The pipeline's per-finding degradation shape: "{source}: {id} unavailable ({reason})".
_DEGRADATION_RE = re.compile(r"^(?P<source>[a-z]+): \S+ unavailable \((?P<reason>[^)]+)\)$")

FIX_DISPLAY_CAP = 3
"""Fix entries shown inline in table/report cells; the rest fold into '+N more'."""


def result_sort_key(result: RankedResult) -> tuple[int, float, float]:
    """Sort key: most urgent decision first, tie-broken by EPSS then CVSS."""
    epss = result.enrichment.epss
    cvss = result.enrichment.cvss
    return (
        -result.verdict.decision.rank,
        -(epss.score if isinstance(epss, EpssData) else -1.0),
        -(cvss.base_score if isinstance(cvss, CvssData) else -1.0),
    )


def short_purl(package: PackageRef) -> str:
    """Compact display form of a purl: no ``pkg:`` prefix, qualifiers, or subpath.

    ``pkg:npm/lodash@4.17.20?arch=x64`` → ``npm/lodash@4.17.20``. The explicit
    ``version`` is appended when the purl itself doesn't already carry it.
    Returns plain text — each formatter applies its own escaping.
    """
    base = package.purl.split("#", 1)[0].split("?", 1)[0].removeprefix("pkg:")
    if package.version and not base.endswith(f"@{package.version}"):
        base = f"{base}@{package.version}"
    return base


def display_fixes(result: RankedResult) -> list[str]:
    """Fix versions for display, scoped to the finding and shortened.

    OSV fix entries read ``"<purl-or-name> <version>"``, one per affected
    sibling package (lodash, lodash-es, …). When the finding names its own
    package, that package's entries win and render as the bare version —
    the "upgrade to X" answer. Otherwise every entry is kept with the
    redundant ``pkg:`` scheme dropped. Deduplicated, order preserved.

    Distro fixes are filed per release under the source package, so a Debian
    11 ``libssl1.1`` matches ``openssl``'s Debian 11 entry only: another
    release's fixed version is not something this host can install.
    """
    versions = result.enrichment.versions
    if not isinstance(versions, VersionData):
        return []
    entries = [entry.removeprefix("pkg:") for entry in versions.fixed]
    if result.finding.package is not None:
        own = _own_fixes(result.finding.package, entries)
        if own is not None:
            entries = own
    return list(dict.fromkeys(entries))


def _own_fixes(package: PackageRef, entries: list[str]) -> list[str] | None:
    """Bare fix versions for ``package`` itself; None if no entry names it."""
    short = short_purl(package)
    head, sep, tail = short.rpartition("@")
    base = _comparable_name(head if sep and tail and "/" not in tail and head else short)
    names = [base]
    if (source := distro_source(package)) is not None:
        names.append(f"{base.rpartition('/')[0]}/{source[0]}")

    parsed: list[tuple[str, _Release | None, str]] = []
    for entry in entries:
        label, sep, version = entry.partition(" ")
        if sep:
            name, qualifiers = purl_parts(label)
            fixed_in = _release(qualifiers.get("distro", ""))
            parsed.append((_comparable_name(name), fixed_in, version))

    host = _release(purl_parts(package.purl)[1].get("distro", ""))
    for name in names:  # the package's own entries, else its source package's
        own = [(fixed_in, version) for label, fixed_in, version in parsed if label == name]
        if not own:
            continue
        # Without an entry for the host's distro family (SUSE names products,
        # not releases) there is nothing to narrow by: show them all.
        if host is None or all(fixed_in is None or fixed_in[0] != host[0] for fixed_in, _ in own):
            return [version for _, version in own]
        return [version for fixed_in, version in own if fixed_in is None or _covers(fixed_in, host)]
    return None


def _comparable_name(name: str) -> str:
    """``rpm/rocky-linux/openssl`` → ``rpm/rocky/openssl``: OSV's spelling → SBOM tools'."""
    return unquote(name).replace("rpm/rocky-linux/", "rpm/rocky/", 1)


#: OSV ecosystem spellings → the ``distro`` qualifier spelling SBOM tools use.
_DISTRO_FAMILY = {
    "rocky-linux": "rocky",
    "red-hat-enterprise_linux": "rhel",
    "redhat": "rhel",
}

_Release = tuple[str, list[str]]


def _release(distro: str) -> _Release | None:
    """``debian-11.6`` / ``alpine-v3.17`` → (family, version parts); None if unversioned."""
    match = re.match(r"([a-z_-]*?)-?v?(\d+(?:\.\d+)*)", distro.lower())
    if match is None:
        return None
    return _DISTRO_FAMILY.get(match[1], match[1]), match[2].split(".")


def _covers(fixed_in: _Release, host: _Release) -> bool:
    """Does a fix filed for ``fixed_in`` apply to ``host``? ``debian-11`` covers 11.6."""
    return fixed_in[0] == host[0] and host[1][: len(fixed_in[1])] == fixed_in[1]


def filter_results(
    results: list[RankedResult],
    *,
    min_decision: Decision | None = None,
    only_kev: bool = False,
    limit: int | None = None,
) -> list[RankedResult]:
    """Display filter shared by every output format: rank, threshold, cap.

    This shapes *output only* — ``--fail-on`` gating and the summary line's
    decision counts always see the unfiltered results, so filtering can never
    silently hide that an Act exists.
    """
    ranked = sorted(results, key=result_sort_key)
    if min_decision is not None:
        ranked = [r for r in ranked if r.verdict.decision.rank >= min_decision.rank]
    if only_kev:
        ranked = [
            r for r in ranked if isinstance(r.enrichment.kev, KevData) and r.enrichment.kev.listed
        ]
    if limit is not None:
        ranked = ranked[:limit]
    return ranked


def degradation_groups(degradations: list[str]) -> tuple[dict[tuple[str, str], int], list[str]]:
    """Group per-finding degradation strings for display.

    The pipeline emits one ``"{source}: {id} unavailable ({reason})"`` string
    per finding per source — thousands on a large offline run. Returns
    ``(groups, passthrough)``: counts keyed by ``(source, reason)`` for
    strings in that shape, and every other string (resolution notes, ingest
    warnings) verbatim in original order. JSON keeps the full flat list;
    only the human formats aggregate.
    """
    groups: dict[tuple[str, str], int] = {}
    passthrough: list[str] = []
    for entry in degradations:
        match = _DEGRADATION_RE.match(entry)
        if match is None:
            passthrough.append(entry)
        else:
            key = (match["source"], match["reason"])
            groups[key] = groups.get(key, 0) + 1
    return groups, passthrough
