"""Enrichment pipeline: fan out to every registered adapter (FRAMEWORK.md §3.3).

Non-CVE finding IDs (GHSA-… from the CLI or a scanner) are alias-resolved to
CVEs via OSV before the fan-out, so every downstream source is queried with
the ID scheme it understands. IDs with no CVE alias enrich under their native
ID — the CVE-only sources answer ``Unavailable(not_found)`` for those and the
verdict is visibly degraded rather than confidently wrong.

Adapters run concurrently via ``asyncio.gather`` with per-adapter exception
capture: an adapter that *raises* (a bug — adapters are supposed to degrade
internally) turns into ``Unavailable(source_down)`` for every CVE rather than
failing the run (CLAUDE.md architecture rule 3).

An adapter whose answer is not the data type its field expects (a bug) is
filled with ``Unavailable(source_down, "adapter returned an unexpected data
type")`` rather than crashing assembly, so the field is visibly degraded.

OSV/GHSA keep-both policy: both sources' answers are first-class —
``Enrichment.versions`` carries OSV's ranges and ``Enrichment.advisory``
carries GHSA's complete answer verbatim. The only merged value is the
*canonical* ``versions`` view: OSV's data when it has any ranges, else
GHSA's, else whatever degradation OSV reported. When both sources produced
ranges and they disagree, OSV is used and the disagreement is recorded in
``RunMetadata.degradations`` — never resolved silently.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

import httpx

import vulnctl.adapters  # noqa: F401  (imports register every bundled adapter)
from vulnctl import __version__
from vulnctl.adapters.base import SourceAdapter, SourceResult, all_adapters
from vulnctl.adapters.osv import OsvAdapter
from vulnctl.cache import Cache
from vulnctl.context import OrgContext
from vulnctl.ingest import IngestError
from vulnctl.ingest.cve_list import parse_vuln_ids
from vulnctl.ingest.cyclonedx import parse_sbom, resolve_findings
from vulnctl.ingest.grype import load_grype
from vulnctl.models import (
    CvssData,
    EnrichedFinding,
    Enrichment,
    EpssData,
    ExploitData,
    Finding,
    GhsaData,
    KevData,
    NvdData,
    RankedResult,
    RunMetadata,
    SourceMeta,
    Unavailable,
    UnavailableReason,
    VersionData,
    is_cve_id,
)
from vulnctl.output.progress import EnrichmentProgress, ProgressReporter
from vulnctl.ssvc.engine import evaluate
from vulnctl.ssvc.tree import DecisionTree

_UNEXPECTED = Unavailable(
    reason=UnavailableReason.SOURCE_DOWN, detail="adapter returned an unexpected data type"
)


def default_client() -> httpx.AsyncClient:
    """The shared HTTP client shape: 30s timeout, vulnctl User-Agent."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(30.0), headers={"User-Agent": f"vulnctl/{__version__}"}
    )


def resolve_inputs(
    vuln_ids: list[str] | None, sbom_path: Path | None, grype_source: str | None
) -> list[Finding] | None:
    """Validate exactly one input mode and parse CVE/GHSA IDs (``None`` = SBOM/Grype).

    Raises:
        IngestError: if not exactly one input mode is given, or an ID is
            malformed — both are input errors the CLI maps to exit 1.
    """
    if sum([bool(vuln_ids), sbom_path is not None, grype_source is not None]) != 1:
        raise IngestError("provide CVE/GHSA IDs, --sbom, or --grype (exactly one input)")
    if vuln_ids:
        try:
            return parse_vuln_ids(vuln_ids)
        except ValueError as exc:
            raise IngestError(str(exc)) from exc
    return None


async def run_enrichment(
    *,
    findings: list[Finding] | None,
    sbom_path: Path | None,
    grype_source: str | None,
    cache: Cache,
    offline: bool,
    credentials: Mapping[str, str] | None = None,
) -> tuple[list[EnrichedFinding], RunMetadata]:
    """Dispatch to the matching enrichment entry point for the chosen input mode.

    Owns the live progress display (stderr, TTY-gated — see
    :mod:`vulnctl.output.progress`); offline runs finish in milliseconds, so
    the display is skipped outright rather than flickering. ``credentials``
    maps adapter name → API key (resolved by the CLI layer).
    """
    reporter = EnrichmentProgress(enabled=False if offline else None)
    with reporter:
        if findings is not None:
            return await enrich_findings(
                findings, cache=cache, offline=offline, progress=reporter, credentials=credentials
            )
        if sbom_path is not None:
            return await enrich_sbom(
                sbom_path, cache=cache, offline=offline, progress=reporter, credentials=credentials
            )
        assert grype_source is not None  # guaranteed by resolve_inputs
        return await enrich_grype(
            grype_source, cache=cache, offline=offline, progress=reporter, credentials=credentials
        )


async def enrich_findings(
    findings: list[Finding],
    *,
    cache: Cache,
    client: httpx.AsyncClient | None = None,
    offline: bool = False,
    extra_degradations: Iterable[str] = (),
    unchecked: Iterable[str] = (),
    progress: ProgressReporter | None = None,
    credentials: Mapping[str, str] | None = None,
) -> tuple[list[EnrichedFinding], RunMetadata]:
    """Enrich every finding from all registered adapters; never raises for a source.

    Non-CVE finding IDs are first alias-resolved to CVEs via OSV (see
    :func:`_resolve_aliases`); the fan-out and run metadata key off the
    post-resolution IDs. ``extra_degradations`` lets callers (the SBOM path)
    surface ingest-time warnings in the run metadata alongside per-source
    degradations, and ``unchecked`` the inputs it could not look up at all.
    """
    own_client = client is None
    if client is None:
        client = default_client()
    try:
        findings, resolution_notes, unresolved = await _resolve_aliases(
            findings, cache=cache, client=client, offline=offline, progress=progress
        )
        cve_ids = list(dict.fromkeys(finding.cve_id for finding in findings))
        keys = credentials or {}
        adapters = [
            cls(client, cache, offline=offline, credential=keys.get(cls.name))
            for cls in all_adapters()
        ]
        if progress is not None:
            for adapter in adapters:
                adapter.progress = progress.add_phase(adapter.name, len(cve_ids))
        raw = await asyncio.gather(
            *(adapter.fetch(cve_ids) for adapter in adapters), return_exceptions=True
        )
    finally:
        if own_client:
            await client.aclose()

    by_source: dict[str, dict[str, SourceResult]] = {}
    for adapter, outcome in zip(adapters, raw, strict=True):
        if isinstance(outcome, BaseException):
            by_source[adapter.name] = _adapter_crashed(adapter, cve_ids, outcome)
        else:
            by_source[adapter.name] = outcome

    results: list[EnrichedFinding] = []
    conflicts: dict[str, None] = {}  # ordered dedupe: duplicate findings, one note
    for finding in findings:
        enrichment, conflict = _assemble(finding.cve_id, by_source)
        if conflict is not None:
            conflicts.setdefault(conflict)
        results.append(EnrichedFinding(finding=finding, enrichment=enrichment))
    metadata = _run_metadata(
        by_source,
        cve_ids,
        offline=offline,
        extra_degradations=[
            *extra_degradations,
            *resolution_notes,
            *conflicts,
            *(note for adapter in adapters for note in adapter.notes),
        ],
        unchecked=[*unchecked, *unresolved],
    )
    return results, metadata


async def _resolve_aliases(
    findings: list[Finding],
    *,
    cache: Cache,
    client: httpx.AsyncClient,
    offline: bool,
    progress: ProgressReporter | None = None,
) -> tuple[list[Finding], list[str], list[str]]:
    """Alias-resolve non-CVE finding IDs (GHSA-…) to CVEs via OSV.

    Returns ``(findings, notes, unresolved)``; ``unresolved`` holds the IDs
    whose lookup *failed*, as opposed to those OSV says have no CVE.

    Resolved findings are rebuilt with the canonical CVE as ``cve_id`` and
    the native ID kept in ``aliases`` (an advisory bundling several CVEs
    becomes one finding per CVE); unresolved IDs (no CVE alias, source
    down, or offline cache miss) keep the native ID and surface one
    degradation note each — fail open, never crash. Findings are then
    re-deduped on ``(cve_id, package purl, package version)``: conservative,
    though two purl-less packages sharing one resolved CVE would merge
    (rare; their aliases/locations union).
    """
    pending = list(dict.fromkeys(f.cve_id for f in findings if not is_cve_id(f.cve_id)))
    if not pending:
        return findings, [], []

    resolver = OsvAdapter(client, cache, offline=offline)
    if progress is not None:
        resolver.progress = progress.add_phase("resolve ids", len(pending))
    resolved = await resolver.resolve_ids(pending)

    notes: dict[str, None] = {}
    unresolved: dict[str, None] = {}
    rebuilt: list[Finding] = []
    for finding in findings:
        answer = resolved.get(finding.cve_id) if not is_cve_id(finding.cve_id) else None
        if answer is None:
            rebuilt.append(finding)
            continue
        if answer.canonical_id != finding.cve_id:
            known_as = dict.fromkeys([finding.cve_id, *finding.aliases, *answer.aliases])
            for cve_id in (answer.canonical_id, *answer.bundled):
                aliases = [alias for alias in known_as if alias != cve_id]
                rebuilt.append(finding.model_copy(update={"cve_id": cve_id, "aliases": aliases}))
            continue
        rebuilt.append(finding)
        if isinstance(answer.versions, Unavailable):
            reason = answer.versions.reason
            if reason is not UnavailableReason.NOT_FOUND:
                unresolved.setdefault(finding.cve_id)
            if reason is UnavailableReason.OFFLINE:
                note = f"osv: {finding.cve_id} not alias-resolved (offline, not in cache)"
            else:
                note = f"osv: {finding.cve_id} alias resolution failed ({reason.value})"
            notes.setdefault(note)
        else:
            notes.setdefault(
                f"osv: {finding.cve_id} has no CVE alias; CVE-only sources cannot answer"
            )
    return _dedup_findings(rebuilt), list(notes), list(unresolved)


def _dedup_findings(findings: list[Finding]) -> list[Finding]:
    """Merge findings sharing (cve_id, package), unioning aliases and locations."""
    merged: dict[tuple[str, str | None, str | None], Finding] = {}
    for finding in findings:
        package = finding.package
        key = (
            finding.cve_id,
            package.purl if package is not None else None,
            package.version if package is not None else None,
        )
        first = merged.get(key)
        if first is None:
            merged[key] = finding
            continue
        merged[key] = first.model_copy(
            update={
                "aliases": list(dict.fromkeys([*first.aliases, *finding.aliases])),
                "locations": list(dict.fromkeys([*first.locations, *finding.locations])),
            }
        )
    return list(merged.values())


async def enrich_sbom(
    sbom_path: Path,
    *,
    cache: Cache,
    client: httpx.AsyncClient | None = None,
    offline: bool = False,
    progress: ProgressReporter | None = None,
    credentials: Mapping[str, str] | None = None,
) -> tuple[list[EnrichedFinding], RunMetadata]:
    """SBOM → packages → findings (OSV discovery) → enrichment, one client throughout.

    Raises:
        IngestError: on a malformed SBOM (fail loud on input); discovery and
            enrichment degradations surface in the run metadata instead.
    """
    packages, warnings, skipped = parse_sbom(sbom_path)
    own_client = client is None
    if client is None:
        client = default_client()
    try:
        adapter = OsvAdapter(client, cache, offline=offline)
        if progress is not None:
            # Total unknown until querybatch answers: indeterminate phase.
            adapter.progress = progress.add_phase("osv discovery", None)
        findings, discovery_warnings, unchecked = await resolve_findings(packages, adapter)
        return await enrich_findings(
            findings,
            cache=cache,
            client=client,
            offline=offline,
            extra_degradations=[*warnings, *discovery_warnings],
            unchecked=[*skipped, *unchecked],
            progress=progress,
            credentials=credentials,
        )
    finally:
        if own_client:
            await client.aclose()


async def enrich_grype(
    source: str,
    *,
    cache: Cache,
    client: httpx.AsyncClient | None = None,
    offline: bool = False,
    progress: ProgressReporter | None = None,
    credentials: Mapping[str, str] | None = None,
) -> tuple[list[EnrichedFinding], RunMetadata]:
    """Grype JSON (file path, or ``-`` for stdin) → findings → enrichment.

    Raises:
        IngestError: on malformed scanner output (fail loud on input).
    """
    findings, warnings = load_grype(source)
    return await enrich_findings(
        findings,
        cache=cache,
        client=client,
        offline=offline,
        extra_degradations=warnings,
        progress=progress,
        credentials=credentials,
    )


def apply_tree(
    results: list[EnrichedFinding], context: OrgContext, tree: DecisionTree
) -> list[RankedResult]:
    """Evaluate every enrichment against the tree — pure glue around the engine."""
    return [
        RankedResult(
            finding=result.finding,
            enrichment=result.enrichment,
            verdict=evaluate(result.enrichment, context, tree),
        )
        for result in results
    ]


def _adapter_crashed(
    adapter: SourceAdapter, cve_ids: list[str], exc: BaseException
) -> dict[str, SourceResult]:
    failure = SourceResult(
        data=Unavailable(reason=UnavailableReason.SOURCE_DOWN, detail=f"adapter raised: {exc!r}"),
        meta=SourceMeta(source=adapter.name, fetched_at=datetime.now(UTC), cache_hit=False),
    )
    return dict.fromkeys(cve_ids, failure)


def _result_for(
    by_source: dict[str, dict[str, SourceResult]], source: str, cve_id: str
) -> SourceResult:
    """The adapter's answer, tolerating an adapter that omitted a CVE (a bug)."""
    result = by_source.get(source, {}).get(cve_id)
    if result is not None:
        return result
    return SourceResult(
        data=Unavailable(reason=UnavailableReason.SOURCE_DOWN, detail="adapter returned no answer"),
        meta=SourceMeta(source=source, fetched_at=datetime.now(UTC), cache_hit=False),
    )


def _assemble(
    cve_id: str, by_source: dict[str, dict[str, SourceResult]]
) -> tuple[Enrichment, str | None]:
    """Fuse one CVE's source answers; also returns an OSV/GHSA conflict note, if any."""
    epss = _result_for(by_source, "epss", cve_id)
    kev = _result_for(by_source, "kev", cve_id)
    nvd = _result_for(by_source, "nvd", cve_id)
    osv = _result_for(by_source, "osv", cve_id)
    ghsa = _result_for(by_source, "ghsa", cve_id)
    exploits = _result_for(by_source, "exploits", cve_id)

    if isinstance(nvd.data, NvdData):
        cvss: CvssData | Unavailable = nvd.data.cvss
        cwes = nvd.data.cwes
    else:
        cvss = nvd.data if isinstance(nvd.data, Unavailable) else _UNEXPECTED
        cwes = []

    advisory = ghsa.data if isinstance(ghsa.data, GhsaData | Unavailable) else _UNEXPECTED
    osv_versions = osv.data if isinstance(osv.data, VersionData | Unavailable) else _UNEXPECTED
    versions, conflict = _merge_versions(cve_id, osv_versions, advisory)

    enrichment = Enrichment(
        epss=epss.data if isinstance(epss.data, EpssData | Unavailable) else _UNEXPECTED,
        kev=kev.data if isinstance(kev.data, KevData | Unavailable) else _UNEXPECTED,
        cvss=cvss,
        cwes=cwes,
        versions=versions,
        advisory=advisory,
        exploits=(
            exploits.data if isinstance(exploits.data, ExploitData | Unavailable) else _UNEXPECTED
        ),
        provenance={
            "epss": epss.meta,
            "kev": kev.meta,
            "nvd": nvd.meta,
            "osv": osv.meta,
            "ghsa": ghsa.meta,
            "exploits": exploits.meta,
        },
    )
    return enrichment, conflict


def _has_ranges(data: VersionData | Unavailable) -> bool:
    return isinstance(data, VersionData) and bool(data.affected or data.fixed)


def _comparable(data: VersionData) -> tuple[set[str], set[str]]:
    """Ranges with package-name spelling evened out, for comparing two sources.

    OSV percent-encodes npm scopes (``%40babel``) and normalizes PyPI names
    (PEP 503); GitHub does neither. Spelling is not a disagreement.
    """

    def normalize(entry: str) -> str:
        label, sep, range_text = unquote(entry).partition(" ")
        if label.startswith("pkg:pypi/"):
            label = re.sub(r"[-_.]+", "-", label).lower()
        return f"{label}{sep}{range_text}"

    return {normalize(e) for e in data.affected}, {normalize(e) for e in data.fixed}


def _merge_versions(
    cve_id: str, osv_data: VersionData | Unavailable, advisory: GhsaData | Unavailable
) -> tuple[VersionData | Unavailable, str | None]:
    """Canonical ``versions`` per the keep-both policy (module docstring)."""
    ghsa_versions = advisory.versions if isinstance(advisory, GhsaData) else None
    if _has_ranges(osv_data):
        assert isinstance(osv_data, VersionData)
        if (
            ghsa_versions is not None
            and _has_ranges(ghsa_versions)
            and _comparable(ghsa_versions) != _comparable(osv_data)
        ):
            return osv_data, f"ghsa: {cve_id} version ranges differ from osv (osv used)"
        return osv_data, None
    if ghsa_versions is not None and _has_ranges(ghsa_versions):
        return ghsa_versions, None
    return osv_data, None


def _run_metadata(
    by_source: dict[str, dict[str, SourceResult]],
    cve_ids: list[str],
    *,
    offline: bool,
    extra_degradations: Iterable[str] = (),
    unchecked: Iterable[str] = (),
) -> RunMetadata:
    hit_rates: dict[str, float] = {}
    degradations: list[str] = list(extra_degradations)
    for source, answers in by_source.items():
        hits = sum(1 for r in answers.values() if r.meta.cache_hit)
        hit_rates[source] = hits / len(cve_ids) if cve_ids else 0.0
        for cve_id in cve_ids:
            data = answers[cve_id].data if cve_id in answers else None
            if isinstance(data, Unavailable) or data is None:
                reason = data.reason.value if isinstance(data, Unavailable) else "missing"
                degradations.append(f"{source}: {cve_id} unavailable ({reason})")
    return RunMetadata(
        sources=sorted(by_source),
        offline=offline,
        cache_hit_rate=hit_rates,
        degradations=sorted(degradations),
        unchecked=sorted(set(unchecked)),
    )
