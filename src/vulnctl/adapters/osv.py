"""OSV.dev adapter: version ranges per CVE and package→vulnerability discovery.

Three roles:

1. Standard enrichment (:meth:`OsvAdapter.fetch`): ``GET /v1/vulns/{id}`` per
   cache miss. OSV serves CVE-native records, so the pipeline's CVE IDs
   resolve directly; an unknown ID is a 404 → ``Unavailable(not_found)``.
   TTL 24h.
2. SBOM discovery (:meth:`OsvAdapter.query_packages`): ``POST /v1/querybatch``
   with (purl, version) yields vulnerability IDs whose detail records are then
   fetched and alias-resolved. Called only by the CycloneDX ingester — the one
   place ingest touches the network (FRAMEWORK.md §3.1).
3. ID alias resolution (:meth:`OsvAdapter.resolve_ids`): CLI- or
   scanner-supplied non-CVE IDs (GHSA-…) resolve to their CVE alias before
   the pipeline fans out to the other sources.

Alias resolution: the canonical ID for a discovered vulnerability is the
record's own ID if it is a CVE, else the lexically first CVE among its
aliases, else the first CVE in its ``upstream`` list, else the native ID is
kept (``Finding.cve_id`` semantics in models.py). Distro records
(``DEBIAN-CVE-…``, ``DSA-…``, ``RHSA-…``) name their CVEs only in
``upstream``, and one advisory may bundle several: the rest are carried in
``ResolvedVuln.bundled`` so each becomes its own finding. Version data parsed
on the discovery path is also cached under the canonical ID, so the pipeline's
later ``fetch`` for the same finding is a cache hit rather than a second
request.

Version ranges: SEMVER/ECOSYSTEM ranges become human-readable strings
("pkg:npm/lodash >=1.0 <4.17.21") and their ``fixed`` events populate
``VersionData.fixed``. GIT commit ranges and enumerated version lists are
skipped — commit hashes and hundred-entry version lists are not actionable
output — so a record publishing only those yields an *empty* ``VersionData``:
a real answer, distinct from ``Unavailable``. Distro ranges are labelled with
their release (``pkg:deb/debian/sudo?distro=debian-11``) because the fixed
version differs per release.

OS packages (deb/apk/rpm) are queried by the name and distro release each
distro's advisories are filed under (see :func:`_package_lookup`): usually the
*source* package, for AlmaLinux and Red Hat the binary one, for Rocky either.
OSV answers a name or distro it doesn't know with an empty result rather than
an error. Where that can't be told apart from a clean package, the answer is
reported as unavailable, never as "no vulnerabilities".

No bundled snapshot: offline mode answers from cache only
(``supports_offline = False``); misses degrade to ``Unavailable(offline)``.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import quote, unquote

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from vulnctl.adapters.base import (
    SourceAdapter,
    SourceResult,
    body_too_large,
    bounded_gather,
    register,
)
from vulnctl.models import (
    CVE_ID_RE,
    PackageRef,
    SourceMeta,
    Unavailable,
    UnavailableReason,
    VersionData,
    distro_source,
    is_cve_id,
    purl_parts,
)

API_URL = "https://api.osv.dev/v1"
_QUERY_BATCH_SIZE = 100  # queries per querybatch request (API cap: 1,000)
_CONCURRENCY = 8  # parallel detail fetches
_MAX_PAGES = 50  # querybatch pages followed per package (1,000 vulnerabilities each)
#: Cache-key prefix for resolved records. Bump when resolution semantics change,
#: so rows written by an older version are not read back ("vuln:" lacked ``upstream``).
_VULN_KEY = "vuln2:"

_RANGE_TYPES = frozenset({"SEMVER", "ECOSYSTEM"})

#: IDs come from scanner files and querybatch responses, and are embedded in
#: the request path — validate before building the URL so a hostile input
#: cannot steer the request at other api.osv.dev endpoints. Covers every
#: published OSV ID scheme (CVE-, GHSA-, PYSEC-, RLSA-2021:1234, …).
_OSV_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")


class ResolvedVuln(BaseModel):
    """One vulnerability discovered for a package, alias-resolved."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

    canonical_id: str  # CVE ID when one exists, else the native ID
    bundled: list[str] = []  # further CVEs the same advisory covers
    native_id: str  # the OSV record's own ID
    aliases: list[str] = []  # every other ID this vulnerability is known by
    versions: VersionData | Unavailable


class PackageVulns(BaseModel):
    """Discovery answer for one package: its vulns, and why any are missing.

    ``unavailable`` with a non-empty ``vulns`` means the listing was cut short.
    ``unqueryable`` marks a package that carries no version to ask about, as
    opposed to a lookup that failed.
    """

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

    package: PackageRef
    vulns: list[ResolvedVuln] = []
    unavailable: Unavailable | None = None
    unqueryable: bool = False


def _str_list(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _canonical_id(native_id: str, aliases: list[str]) -> str:
    """The ID a Finding should carry: the CVE if one exists, else the native ID."""
    if CVE_ID_RE.fullmatch(native_id):
        return native_id.upper()
    cves = sorted(alias.upper() for alias in aliases if CVE_ID_RE.fullmatch(alias))
    return cves[0] if cves else native_id


def _split_purl(package: PackageRef) -> tuple[str, str | None]:
    """Split into (purl without version/qualifiers, version); explicit version wins.

    A trailing ``@version`` is recognized only when the part after the last
    ``@`` contains no ``/`` — this keeps unencoded npm scopes
    (``pkg:npm/@scope/name``) intact.
    """
    base = package.purl.split("#", 1)[0].split("?", 1)[0]
    version = package.version
    head, sep, tail = base.rpartition("@")
    if sep and tail and "/" not in tail and head not in ("", "pkg:"):
        base = head
        version = version or unquote(tail)
    return base, version


class _Lookup(NamedTuple):
    """What to ask OSV about one package."""

    queries: dict[str, dict[str, Any]]  # cache key → querybatch query; answers are merged
    unsure: str | None = None  # why an empty answer would not mean "no vulnerabilities"


#: purl namespaces some SBOM tools use → the one OSV files the distro under.
_NAMESPACES = {
    "alma": "almalinux",
    "opensuse-leap": "opensuse",
    "opensuse-tumbleweed": "opensuse",
    "opensuse.leap": "opensuse",
    "opensuse.tumbleweed": "opensuse",
    "rhel": "redhat",
    "rocky": "rocky-linux",
    "sled": "suse",
    "sles": "suse",
}


def _package_lookup(package: PackageRef, base: str, version: str) -> _Lookup | Unavailable:
    """Build the querybatch queries for one package.

    Language packages are queried by bare purl. OS packages need the name and
    release their distro's advisories use, in the spelling OSV indexes:

    - Debian/Ubuntu: source package, purl plus ``distro``; without a release,
      all releases
    - Alpine: source package, ``Alpine:vX.Y`` ecosystem (its purls match nothing)
    - Rocky: source *and* binary package, as either may be missing from an
      advisory; per-major ecosystem, else the distro-wide purl
    - AlmaLinux: binary package; per-major ecosystem, else the purl
    - Red Hat: binary package, purl (all releases)
    - SUSE, openSUSE, openEuler, Mageia: source package, purl (all releases)
    - Wolfi, Chainguard: source and binary package, purl (unversioned distros)
    - any other distro: both, purl. OSV may or may not know it, so only a
      non-empty answer counts.
    """

    def by_purl(purl: str, version: str) -> tuple[str, dict[str, Any]]:
        return f"pkg:{purl}@{version}", {"package": {"purl": purl}, "version": version}

    def by_ecosystem(ecosystem: str, name: str, version: str) -> tuple[str, dict[str, Any]]:
        target = {"name": name, "ecosystem": ecosystem}
        return f"pkg:{ecosystem}/{name}@{version}", {"package": target, "version": version}

    kind, _, rest = base.removeprefix("pkg:").partition("/")
    if kind not in ("deb", "apk", "rpm"):
        return _Lookup(dict([by_purl(base, version)]))

    raw_namespace, _, raw_name = rest.partition("/")
    namespace = _NAMESPACES.get(raw_namespace.lower(), raw_namespace.lower())
    qualifiers = purl_parts(package.purl)[1]
    distro = qualifiers.get("distro", "").lower()
    release = re.search(r"(\d+)(?:\.(\d+))?", distro)
    if kind != "apk" and ":" not in version and (epoch := qualifiers.get("epoch")):
        version = f"{epoch}:{version}"

    binary = (unquote(raw_name), version)
    known = distro_source(package)
    source = binary if known is None else (known[0], known[1] or version)
    unsure = (
        "OSV returned nothing, and the SBOM does not name the source package"
        if known is None
        else None
    )

    def purl_of(name: str) -> str:
        return f"pkg:{kind}/{namespace}/{quote(name, safe='')}"

    def purls(*packages: tuple[str, str], suffix: str = "") -> dict[str, dict[str, Any]]:
        return dict(by_purl(purl_of(name) + suffix, version) for name, version in packages)

    def ecosystem(label: str, *packages: tuple[str, str]) -> dict[str, dict[str, Any]]:
        return dict(by_ecosystem(label, name, version) for name, version in packages)

    match (kind, namespace):
        case ("deb", "debian" | "ubuntu"):
            suffix = f"?distro={quote(distro, safe='')}" if release is not None else ""
            return _Lookup(purls(source, suffix=suffix), unsure)
        case ("apk", "alpine"):
            if release is None or release[2] is None:
                return Unavailable(
                    reason=UnavailableReason.NOT_FOUND,
                    detail="Alpine packages need a distro=alpine-X.Y purl qualifier",
                )
            return _Lookup(ecosystem(f"Alpine:v{release[1]}.{release[2]}", source), unsure)
        case ("apk", "wolfi" | "chainguard"):
            return _Lookup(purls(source, binary), unsure)
        case ("rpm", "rocky-linux"):
            if release is None:
                return _Lookup(purls(source, binary), unsure)
            return _Lookup(ecosystem(f"Rocky Linux:{release[1]}", source, binary), unsure)
        case ("rpm", "almalinux") if release is not None:
            return _Lookup(ecosystem(f"AlmaLinux:{release[1]}", binary))
        case ("rpm", "almalinux" | "redhat"):
            return _Lookup(purls(binary))
        case ("rpm", "suse" | "opensuse" | "openeuler" | "mageia"):
            return _Lookup(purls(source), unsure)
    return _Lookup(
        purls(source, binary),
        f"OSV returned nothing, and may not cover {kind}/{raw_namespace} at all",
    )


def _format_range(label: str | None, introduced: str | None, bound: str | None) -> str:
    parts: list[str] = []
    if introduced not in (None, "0"):
        parts.append(f">={introduced}")
    if bound is not None:
        parts.append(bound)
    range_text = " ".join(parts) if parts else "all versions"
    return f"{label} {range_text}" if label else range_text


def _range_strings(label: str | None, events: Any) -> tuple[list[str], list[str]]:
    """Fold one range's introduced/fixed/last_affected events into strings."""
    affected: list[str] = []
    fixed: list[str] = []
    introduced: str | None = None
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            introduced = str(event["introduced"])
        elif "fixed" in event:
            fix = str(event["fixed"])
            affected.append(_format_range(label, introduced, f"<{fix}"))
            fixed.append(f"{label} {fix}" if label else fix)
            introduced = None
        elif "last_affected" in event:
            affected.append(_format_range(label, introduced, f"<={event['last_affected']}"))
            introduced = None
    if introduced is not None:  # open-ended range: introduced but never closed
        affected.append(_format_range(label, introduced, None))
    return affected, fixed


def _range_label(package: Any) -> str | None:
    """Label for one affected package: its purl (or name), plus distro release if any."""
    if not isinstance(package, dict):
        return None
    raw_label = package.get("purl") or package.get("name")
    if raw_label is None:
        return None
    label = str(raw_label)
    if not label.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/")):
        return label
    base = purl_parts(label)[0]
    ecosystem = str(package.get("ecosystem") or "").lower()
    if ":" not in ecosystem:
        return base
    return f"{base}?distro={re.sub('[ :]+', '-', ecosystem)}"


def _merge_versions(answers: list[VersionData]) -> VersionData:
    """Combine records describing one CVE; the first to cover a package wins.

    One CVE can come from several records (npm's GHSA and Debian's DSA, or a
    GHSA and a PYSEC for the same package). Each package keeps a single
    record's ranges, so overlapping records never produce contradictory ones.
    """
    affected: list[str] = []
    fixed: list[str] = []
    covered: set[str] = set()
    for data in answers:
        labels = {_entry_label(entry) for entry in (*data.affected, *data.fixed)}
        new = labels - covered
        affected.extend(entry for entry in data.affected if _entry_label(entry) in new)
        fixed.extend(entry for entry in data.fixed if _entry_label(entry) in new)
        covered |= new
    return VersionData(affected=affected, fixed=fixed)


def _entry_label(entry: str) -> str:
    return entry.split(" ", 1)[0]


def _parse_versions(record: dict[str, Any]) -> VersionData:
    """Extract affected/fixed version strings from an OSV record, defensively."""
    affected: list[str] = []
    fixed: list[str] = []
    entries = record.get("affected")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        label = _range_label(entry.get("package"))
        ranges = entry.get("ranges")
        for rng in ranges if isinstance(ranges, list) else []:
            if not isinstance(rng, dict) or rng.get("type") not in _RANGE_TYPES:
                continue
            more_affected, more_fixed = _range_strings(label, rng.get("events"))
            affected.extend(more_affected)
            fixed.extend(more_fixed)
    return VersionData(affected=list(dict.fromkeys(affected)), fixed=list(dict.fromkeys(fixed)))


def _parse_page(result: Any) -> tuple[list[str], str | None]:
    """One querybatch result → (vulnerability IDs, next page token if truncated)."""
    if not isinstance(result, dict):
        return [], None
    vulns = result.get("vulns")
    ids = [
        vuln["id"]
        for vuln in (vulns if isinstance(vulns, list) else [])
        if isinstance(vuln, dict) and isinstance(vuln.get("id"), str)
    ]
    token = result.get("next_page_token")
    return ids, token if isinstance(token, str) and token else None


@register
class OsvAdapter(SourceAdapter):
    """Cache-through OSV lookups; also the SBOM path's package→CVE resolver."""

    name = "osv"
    ttl = timedelta(hours=24)
    supports_offline = False

    async def fetch(self, cve_ids: list[str]) -> dict[str, SourceResult]:
        results: dict[str, SourceResult] = {}
        misses: list[str] = []
        for cve_id in cve_ids:
            cached = self._cached_result(cve_id)
            if cached is not None:
                results[cve_id] = cached
            else:
                misses.append(cve_id)

        self.progress(len(results))  # cache answers
        if self._offline:
            for cve_id in misses:
                results[cve_id] = self._unavailable(
                    UnavailableReason.OFFLINE, "OSV has no bundled snapshot; cache miss"
                )
            self.progress(len(misses))
        elif misses:

            async def _one(cve_id: str) -> SourceResult:
                result = await self._fetch_one(cve_id)
                self.progress(1)
                return result

            fetched = await bounded_gather((_one(cve_id) for cve_id in misses), limit=_CONCURRENCY)
            results.update(zip(misses, fetched, strict=True))
        return results

    async def query_packages(self, packages: list[PackageRef]) -> list[PackageVulns]:
        """Resolve each package to its vulnerabilities (the ``--sbom`` path)."""
        lookups: list[_Lookup | Unavailable] = []
        unqueryable: set[int] = set()
        answers: dict[str, tuple[list[str], Unavailable | None]] = {}  # by cache key
        pending: dict[str, dict[str, Any]] = {}
        for index, package in enumerate(packages):
            base, version = _split_purl(package)
            if version is None:
                unqueryable.add(index)
                lookups.append(
                    Unavailable(
                        reason=UnavailableReason.NOT_FOUND,
                        detail="package has no version; cannot query OSV",
                    )
                )
                continue
            lookup = _package_lookup(package, base, version)
            lookups.append(lookup)
            if isinstance(lookup, Unavailable):
                continue
            for key, query in lookup.queries.items():
                if key in answers or key in pending:
                    continue  # binaries of one source package share a query
                cached = self._cached_ids(key)
                if cached is not None:
                    answers[key] = cached, None
                elif self._offline:
                    offline = UnavailableReason.OFFLINE
                    answers[key] = [], Unavailable(reason=offline, detail="package not in cache")
                else:
                    pending[key] = query

        keys = list(pending)
        for start in range(0, len(keys), _QUERY_BATCH_SIZE):
            chunk = keys[start : start + _QUERY_BATCH_SIZE]
            fetched = await self._query_all_pages([pending[key] for key in chunk])
            for key, (ids, failure) in zip(chunk, fetched, strict=True):
                answers[key] = ids, failure
                if failure is None:
                    self._cache.set(self.name, key, json.dumps(ids))

        found: list[list[str]] = []
        failures: list[Unavailable | None] = []
        for lookup in lookups:
            if isinstance(lookup, Unavailable):
                found.append([])
                failures.append(lookup)
                continue
            parts = [answers[key] for key in lookup.queries]
            ids = list(dict.fromkeys(vuln_id for part, _ in parts for vuln_id in part))
            failure = next((failure for _, failure in parts if failure is not None), None)
            if failure is None and not ids and lookup.unsure is not None:
                failure = Unavailable(reason=UnavailableReason.NOT_FOUND, detail=lookup.unsure)
            found.append(ids)
            failures.append(failure)

        details = await self.resolve_ids(
            list(dict.fromkeys(vuln_id for ids in found for vuln_id in ids))
        )
        return [
            PackageVulns(
                package=package,
                vulns=[details[vuln_id] for vuln_id in found[index]],
                unavailable=failures[index],
                unqueryable=index in unqueryable,
            )
            for index, package in enumerate(packages)
        ]

    async def resolve_ids(self, vuln_ids: list[str]) -> dict[str, ResolvedVuln]:
        """Alias-resolve OSV-scheme IDs (GHSA-…, PYSEC-…) to CVE-preferred IDs.

        Cache-through and offline-aware: a cache miss offline or a failed
        fetch keeps the native ID as canonical with degraded ``versions``
        rather than dropping the vulnerability. Resolved records cache-write
        under both their own ID and the canonical ID, so the pipeline's
        later :meth:`fetch` for the resolved CVE is a cache hit.
        """
        return await self._resolve_details(vuln_ids)

    # --- enrichment path -------------------------------------------------------

    def _cached_result(self, cve_id: str) -> SourceResult | None:
        entry = self._cache.get_entry(self.name, cve_id, self._cache_ttl())
        if entry is None:
            return None
        try:
            data = VersionData.model_validate_json(entry.payload)
        except ValidationError:
            return None  # cache row written by an incompatible version: refetch
        return SourceResult(data=data, meta=self._meta(entry.fetched_at, cache_hit=True))

    async def _fetch_one(self, cve_id: str) -> SourceResult:
        record = await self._get_record(cve_id)
        if isinstance(record, Unavailable):
            return SourceResult(data=record, meta=self._meta(datetime.now(UTC), cache_hit=False))
        data = _parse_versions(record)
        self._cache.set(self.name, cve_id, data.model_dump_json())
        return SourceResult(data=data, meta=self._meta(datetime.now(UTC), cache_hit=False))

    async def _get_record(self, vuln_id: str) -> dict[str, Any] | Unavailable:
        if not _OSV_ID_RE.fullmatch(vuln_id):
            return Unavailable(
                reason=UnavailableReason.NOT_FOUND, detail="not a valid OSV vulnerability ID"
            )
        try:
            response = await self._send_with_retry(
                lambda: self._client.get(f"{API_URL}/vulns/{vuln_id}")
            )
        except httpx.HTTPError as exc:
            return Unavailable(reason=UnavailableReason.SOURCE_DOWN, detail=str(exc))
        if response.status_code == 404:
            return Unavailable(
                reason=UnavailableReason.NOT_FOUND, detail="OSV has no record for this ID"
            )
        if response.status_code == 429:
            return Unavailable(reason=UnavailableReason.RATE_LIMITED, detail="HTTP 429")
        if response.status_code != 200:
            return Unavailable(
                reason=UnavailableReason.SOURCE_DOWN, detail=f"HTTP {response.status_code}"
            )
        if body_too_large(response):
            return Unavailable(
                reason=UnavailableReason.SOURCE_DOWN, detail="response exceeds size limit"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            return Unavailable(reason=UnavailableReason.SOURCE_DOWN, detail=f"invalid JSON: {exc}")
        if not isinstance(payload, dict):
            return Unavailable(
                reason=UnavailableReason.SOURCE_DOWN, detail="unrecognized response shape"
            )
        return payload

    # --- discovery path --------------------------------------------------------

    def _cached_ids(self, cache_key: str) -> list[str] | None:
        payload = self._cache.get(self.name, cache_key, self._cache_ttl())
        if payload is None:
            return None
        try:
            ids = json.loads(payload)
        except ValueError:
            return None
        if isinstance(ids, list) and all(isinstance(vuln_id, str) for vuln_id in ids):
            return ids
        return None  # cache row written by an incompatible version: refetch

    async def _query_all_pages(
        self, queries: list[dict[str, Any]]
    ) -> list[tuple[list[str], Unavailable | None]]:
        """Run ``queries``, following each one's pages to the end.

        Returns ``(ids, failure)`` per query. A failure part-way through keeps
        the IDs already listed, so the caller can report them *and* the gap.
        """
        found: list[dict[str, None]] = [{} for _ in queries]
        failures: list[Unavailable | None] = [None] * len(queries)
        pending = list(enumerate(queries))
        for _ in range(_MAX_PAGES):
            pages = await self._query_page([query for _, query in pending])
            following: list[tuple[int, dict[str, Any]]] = []
            for (index, query), page in zip(pending, pages, strict=True):
                if isinstance(page, Unavailable):
                    failures[index] = page
                    continue
                ids, token = page
                found[index].update(dict.fromkeys(ids))
                if token is not None:
                    following.append((index, {**query, "page_token": token}))
            pending = following
            if not pending:
                break
        for index, _ in pending:
            failures[index] = Unavailable(
                reason=UnavailableReason.SOURCE_DOWN, detail=f"more than {_MAX_PAGES} result pages"
            )
        return [(list(ids), failure) for ids, failure in zip(found, failures, strict=True)]

    async def _query_page(
        self, queries: list[dict[str, Any]]
    ) -> list[tuple[list[str], str | None] | Unavailable]:
        """One querybatch request: ``(ids, next page token)`` or a failure per query."""
        try:
            response = await self._send_with_retry(
                lambda: self._client.post(f"{API_URL}/querybatch", json={"queries": queries})
            )
            if response.status_code == 400 and len(queries) > 1:
                # OSV rejects a whole batch over one bad query (e.g. a malformed
                # purl). Split it so only the offender goes unanswered.
                middle = len(queries) // 2
                return [
                    *await self._query_page(queries[:middle]),
                    *await self._query_page(queries[middle:]),
                ]
            response.raise_for_status()
            if body_too_large(response):
                failure = Unavailable(
                    reason=UnavailableReason.SOURCE_DOWN, detail="response exceeds size limit"
                )
                return [failure] * len(queries)
            payload = response.json()
        except httpx.HTTPStatusError as exc:
            reason = (
                UnavailableReason.RATE_LIMITED
                if exc.response.status_code == 429
                else UnavailableReason.SOURCE_DOWN
            )
            failure = Unavailable(reason=reason, detail=f"HTTP {exc.response.status_code}")
            return [failure] * len(queries)
        except (httpx.HTTPError, ValueError) as exc:
            failure = Unavailable(reason=UnavailableReason.SOURCE_DOWN, detail=str(exc))
            return [failure] * len(queries)

        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or len(results) != len(queries):
            failure = Unavailable(
                reason=UnavailableReason.SOURCE_DOWN,
                detail="unrecognized querybatch response shape",
            )
            return [failure] * len(queries)
        return [_parse_page(result) for result in results]

    async def _resolve_details(self, vuln_ids: list[str]) -> dict[str, ResolvedVuln]:
        resolved: dict[str, ResolvedVuln] = {}
        misses: list[str] = []
        for vuln_id in vuln_ids:
            cached = self._cached_vuln(vuln_id)
            if cached is not None:
                resolved[vuln_id] = cached
            else:
                misses.append(vuln_id)
        self.progress(len(resolved))  # cache answers
        if self._offline:
            for vuln_id in misses:
                resolved[vuln_id] = ResolvedVuln(
                    canonical_id=vuln_id,
                    native_id=vuln_id,
                    versions=Unavailable(
                        reason=UnavailableReason.OFFLINE, detail="record not in cache"
                    ),
                )
            self.progress(len(misses))
            return resolved

        async def _one(vuln_id: str) -> ResolvedVuln:
            result = await self._resolve_one(vuln_id)
            self.progress(1)
            return result

        fetched = await bounded_gather((_one(vuln_id) for vuln_id in misses), limit=_CONCURRENCY)
        resolved.update(zip(misses, fetched, strict=True))
        self._cache_canonical_versions(vuln_ids, resolved, fetched)
        return resolved

    def _cache_canonical_versions(
        self, vuln_ids: list[str], resolved: dict[str, ResolvedVuln], fetched: list[ResolvedVuln]
    ) -> None:
        """Cache version data under each CVE that ``fetched`` records resolved to.

        The pipeline's later :meth:`fetch` for those findings becomes a cache
        hit instead of a second request. Records are merged in request order,
        so the result does not depend on which response arrived first.
        """
        touched = {
            cve_id
            for vuln in fetched
            if isinstance(vuln.versions, VersionData)
            for cve_id in (vuln.canonical_id, *vuln.bundled)
        }
        answers: dict[str, list[VersionData]] = {}
        for vuln in (resolved[vuln_id] for vuln_id in vuln_ids):
            if isinstance(vuln.versions, VersionData):
                for cve_id in touched.intersection((vuln.canonical_id, *vuln.bundled)):
                    answers.setdefault(cve_id, []).append(vuln.versions)
        for cve_id, versions in answers.items():
            self._cache.set(self.name, cve_id, _merge_versions(versions).model_dump_json())

    def _cached_vuln(self, vuln_id: str) -> ResolvedVuln | None:
        payload = self._cache.get(self.name, f"{_VULN_KEY}{vuln_id}", self._cache_ttl())
        if payload is None:
            return None
        try:
            return ResolvedVuln.model_validate_json(payload)
        except ValidationError:
            return None  # cache row written by an incompatible version: refetch

    async def _resolve_one(self, vuln_id: str) -> ResolvedVuln:
        record = await self._get_record(vuln_id)
        if isinstance(record, Unavailable):
            # Keep the vuln, visibly degraded — discovery must not drop it.
            return ResolvedVuln(canonical_id=vuln_id, native_id=vuln_id, versions=record)
        aliases = _str_list(record.get("aliases"))
        native_id = str(record.get("id") or vuln_id)
        canonical_id = _canonical_id(native_id, aliases)
        bundled: list[str] = []
        if not is_cve_id(canonical_id):
            upstream = {i.upper() for i in _str_list(record.get("upstream")) if is_cve_id(i)}
            if upstream:
                canonical_id, *bundled = sorted(upstream)
        resolved = ResolvedVuln(
            canonical_id=canonical_id,
            bundled=bundled,
            native_id=native_id,
            aliases=[a for a in dict.fromkeys([native_id, *aliases]) if a != canonical_id],
            versions=_parse_versions(record),
        )
        self._cache.set(self.name, f"{_VULN_KEY}{vuln_id}", resolved.model_dump_json())
        return resolved

    # --- shared helpers --------------------------------------------------------

    def _meta(self, fetched_at: datetime, *, cache_hit: bool) -> SourceMeta:
        return SourceMeta(source=self.name, fetched_at=fetched_at, cache_hit=cache_hit)

    def _unavailable(self, reason: UnavailableReason, detail: str) -> SourceResult:
        return SourceResult(
            data=Unavailable(reason=reason, detail=detail),
            meta=self._meta(datetime.now(UTC), cache_hit=False),
        )
