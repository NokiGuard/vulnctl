"""Core data models.

Every data structure crossing a module boundary is a Pydantic v2 model in
strict mode (no type coercion from Python values) and frozen (value objects).
``Unavailable`` is a first-class value, not ``None``: it carries *why* a piece
of enrichment data is missing and flows into the decision path so degraded
verdicts are visibly degraded (FRAMEWORK.md §2).
"""

from __future__ import annotations

import re
from datetime import date, datetime
from enum import StrEnum
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field

_MODEL_CONFIG = ConfigDict(strict=True, frozen=True, extra="forbid")

#: The two vulnerability-ID schemes vulnctl accepts as input. Shared here —
#: the one module both ingest and adapters may import (CLAUDE.md rule 1) —
#: so the schemes cannot drift between validation sites.
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
GHSA_ID_RE = re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)


def is_cve_id(vuln_id: str) -> bool:
    """True when ``vuln_id`` is a CVE identifier — the only scheme the
    CVE-keyed sources (EPSS, KEV, NVD, the exploit index) can answer for."""
    return CVE_ID_RE.fullmatch(vuln_id) is not None


class IngestSource(StrEnum):
    """How a finding entered the pipeline (SPEC.md §4.1, v0.1 inputs)."""

    CLI = "cli"
    CYCLONEDX = "cyclonedx"
    GRYPE = "grype"


class UnavailableReason(StrEnum):
    """Why an enrichment field could not be populated."""

    SOURCE_DOWN = "source_down"
    OFFLINE = "offline"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"


class Unavailable(BaseModel):
    """Marker value for enrichment data that could not be fetched."""

    model_config = _MODEL_CONFIG

    reason: UnavailableReason
    detail: str | None = None


class PackageRef(BaseModel):
    """A package identified by purl, present on SBOM/scanner ingest paths."""

    model_config = _MODEL_CONFIG

    purl: str
    version: str | None = None
    #: Distro source package, as ``name`` or ``name@version``, when the SBOM
    #: states it somewhere other than the purl. See :func:`distro_source`.
    source: str | None = None


def purl_parts(purl: str) -> tuple[str, dict[str, str]]:
    """Split a purl into (everything before ``?``/``#``, percent-decoded qualifiers)."""
    base, _, query = purl.split("#", 1)[0].partition("?")
    pairs = (part.partition("=") for part in query.split("&") if "=" in part)
    return base, {key.lower(): unquote(value) for key, _, value in pairs}


def distro_source(package: PackageRef) -> tuple[str, str | None] | None:
    """(source package name, source version) for a deb/apk/rpm binary package.

    Most distro advisories are filed against *source* packages (``openssl``),
    while SBOMs list the installed binaries (``libssl1.1``). Syft records the
    link in the purl's ``upstream`` qualifier: ``name`` or ``name@version``, or
    for rpm the source file name, ``openssl-3.0.1-1.el9.src.rpm``, which omits
    the epoch. Other generators state it elsewhere; ingest puts that in
    ``PackageRef.source``. None means the source package is not known.
    """
    if not package.purl.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/")):
        return None
    qualifiers = purl_parts(package.purl)[1]
    upstream = package.source or qualifiers.get("upstream", "")
    if (srpm := re.fullmatch(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm", upstream)) is not None:
        epoch = qualifiers.get("epoch")
        return srpm[1], f"{epoch}:{srpm[2]}" if epoch else srpm[2]
    name, _, version = upstream.partition("@")
    return (name, version or None) if name else None


class Finding(BaseModel):
    """Normalized unit of work produced by the ingest layer.

    ``cve_id`` holds the canonical vulnerability ID: a CVE ID where one
    exists, else the native OSV/GHSA ID. Alias resolution happens in the
    OSV adapter for SBOM discovery, and in the pipeline (via the same
    adapter) for CLI- or scanner-supplied GHSA IDs. ``aliases`` records the
    other IDs the same vulnerability is known by, preserving the audit
    trail of that resolution (e.g. the GHSA ID that resolved to this CVE).

    ``scanner_severity`` is the ingesting scanner's own severity label,
    carried as informational metadata only — it never feeds the SSVC
    engine. ``locations`` lists the file paths a scanner reported for this
    finding (several when layer dedup merged repeated matches).
    """

    model_config = _MODEL_CONFIG

    cve_id: str
    source: IngestSource
    package: PackageRef | None = None
    asset_hint: str | None = None
    aliases: list[str] = []
    scanner_severity: str | None = None
    locations: list[str] = []


class EpssData(BaseModel):
    """FIRST EPSS exploitation-probability data for one CVE."""

    model_config = _MODEL_CONFIG

    score: float = Field(ge=0.0, le=1.0)
    percentile: float = Field(ge=0.0, le=1.0)
    date: date


class KevData(BaseModel):
    """CISA Known Exploited Vulnerabilities catalog membership."""

    model_config = _MODEL_CONFIG

    listed: bool
    date_added: date | None = None
    ransomware: bool = False
    #: The live feed was unreachable and an older copy answered. ``listed=False``
    #: then only means "not listed as of that copy".
    stale: bool = False


class CvssData(BaseModel):
    """CVSS scoring data (NVD)."""

    model_config = _MODEL_CONFIG

    vector: str
    base_score: float = Field(ge=0.0, le=10.0)
    severity: str


class NvdData(BaseModel):
    """Combined NVD answer for one CVE: CVSS scoring plus CWE classification.

    The NVD adapter is the single source for both ``Enrichment.cvss`` and
    ``Enrichment.cwes``; the pipeline unpacks this into those two fields.
    """

    model_config = _MODEL_CONFIG

    cvss: CvssData | Unavailable
    cwes: list[str] = []


class VersionData(BaseModel):
    """Affected / fixed version ranges (OSV/GHSA)."""

    model_config = _MODEL_CONFIG

    affected: list[str] = []
    fixed: list[str] = []


class GhsaData(BaseModel):
    """GitHub Security Advisory detail for one vulnerability.

    ``severity`` is GitHub's label, informational only — it never feeds the
    SSVC engine. ``versions`` holds GHSA's own ranges verbatim; they are kept
    here even when OSV's data fills the canonical ``Enrichment.versions``
    (keep-both policy, see pipeline module docstring).
    """

    model_config = _MODEL_CONFIG

    ghsa_id: str
    severity: str
    summary: str
    versions: VersionData


class ExploitData(BaseModel):
    """Public exploit presence indicators."""

    model_config = _MODEL_CONFIG

    edb_ids: list[str] = []
    msf_modules: list[str] = []
    nuclei_templates: list[str] = []


class SourceMeta(BaseModel):
    """Provenance for one source's contribution to an enrichment."""

    model_config = _MODEL_CONFIG

    source: str
    fetched_at: datetime
    cache_hit: bool


class Enrichment(BaseModel):
    """Fused intelligence for one finding, produced by the pipeline.

    Each source-backed field is either its data model or ``Unavailable`` —
    a source outage degrades the field, never the run (SPEC.md FR-8).
    """

    model_config = _MODEL_CONFIG

    epss: EpssData | Unavailable
    kev: KevData | Unavailable
    cvss: CvssData | Unavailable
    cwes: list[str] = []
    versions: VersionData | Unavailable
    advisory: GhsaData | Unavailable
    exploits: ExploitData | Unavailable
    provenance: dict[str, SourceMeta] = {}


class EnrichedFinding(BaseModel):
    """A finding paired with its enrichment, before the SSVC engine runs.

    :func:`vulnctl.pipeline.apply_tree` turns each into a ``RankedResult``
    (adding the ``Verdict``), which is what the output layer consumes.
    """

    model_config = _MODEL_CONFIG

    finding: Finding
    enrichment: Enrichment


class RunMetadata(BaseModel):
    """Run-level facts the pipeline emits alongside results (FRAMEWORK.md §3.3)."""

    model_config = _MODEL_CONFIG

    sources: list[str]
    offline: bool
    cache_hit_rate: dict[str, float]
    degradations: list[str] = []
    #: Inputs (package purls or vulnerability IDs) whose vulnerabilities could
    #: not be determined: a finding may be missing entirely, not just degraded.
    unchecked: list[str] = []


class Decision(StrEnum):
    """SSVC outcome, in ascending priority order. Compare via :attr:`rank`."""

    TRACK = "track"
    TRACK_STAR = "track*"
    ATTEND = "attend"
    ACT = "act"

    @property
    def rank(self) -> int:
        """Ascending priority: TRACK=0, TRACK_STAR=1, ATTEND=2, ACT=3."""
        order = (Decision.TRACK, Decision.TRACK_STAR, Decision.ATTEND, Decision.ACT)
        return order.index(self)


class DecisionPathStep(BaseModel):
    """One tree-node visit: which input was read, its value, and its origin."""

    model_config = _MODEL_CONFIG

    node: str
    value: str
    value_source: str


class DecisionPath(BaseModel):
    """Ordered record of every node visited en route to a decision."""

    model_config = _MODEL_CONFIG

    steps: list[DecisionPathStep] = []


class Verdict(BaseModel):
    """SSVC engine output: the decision plus the audit trail behind it."""

    model_config = _MODEL_CONFIG

    decision: Decision
    path: DecisionPath
    tree_id: str
    inputs_degraded: bool


class Counterfactual(BaseModel):
    """One single-input change that would alter the decision (``explain``)."""

    model_config = _MODEL_CONFIG

    node: str
    value: str
    decision: Decision


class RankedResult(BaseModel):
    """Finding + Enrichment + Verdict — the unit every formatter consumes (§3.6)."""

    model_config = _MODEL_CONFIG

    finding: Finding
    enrichment: Enrichment
    verdict: Verdict
