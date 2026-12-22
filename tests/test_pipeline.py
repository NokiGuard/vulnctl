"""Pipeline integration tests: CVEs through all registered adapters, fixtures only."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from conftest import FIXTURES_DIR, LoadFixture, MakeClient
from vulnctl.adapters import base
from vulnctl.adapters.base import SourceAdapter, SourceResult
from vulnctl.cache import Cache
from vulnctl.context import OrgContext
from vulnctl.gate import gate_exit_code
from vulnctl.ingest import IngestError
from vulnctl.models import (
    CvssData,
    Decision,
    EpssData,
    ExploitData,
    Finding,
    GhsaData,
    IngestSource,
    KevData,
    Unavailable,
    UnavailableReason,
    VersionData,
)
from vulnctl.pipeline import _merge_versions, apply_tree, enrich_findings, enrich_grype, enrich_sbom
from vulnctl.ssvc.tree import load_bundled_tree


@pytest.fixture
def cache(tmp_path: Path) -> Cache:
    return Cache(path=tmp_path / "cache.db")


def _finding(cve_id: str) -> Finding:
    return Finding(cve_id=cve_id, source=IngestSource.CLI)


def _live_router(load_fixture: LoadFixture) -> callable[[httpx.Request], httpx.Response]:
    nvd_fixtures = {
        "CVE-2021-44228": "cve-2021-44228.json",
        "CVE-2023-4863": "multiple-cvss.json",
        "CVE-1999-0095": "v2-only.json",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.first.org":
            return httpx.Response(200, text=load_fixture("epss", "batch.json"))
        if host == "www.cisa.gov":
            return httpx.Response(200, text=load_fixture("kev", "catalog.json"))
        if host == "services.nvd.nist.gov":
            name = nvd_fixtures[request.url.params["cveId"]]
            return httpx.Response(200, text=load_fixture("nvd", name))
        if host == "api.osv.dev":
            if request.url.path == "/v1/vulns/CVE-2021-44228":
                return httpx.Response(200, text=load_fixture("osv", "cve-2021-44228.json"))
            return httpx.Response(404, text=load_fixture("osv", "not-found.json"))
        if host == "api.github.com":
            if request.url.params.get("cve_id") == "CVE-2021-23337":
                return httpx.Response(200, text=load_fixture("ghsa", "advisory-by-cve.json"))
            return httpx.Response(200, text=load_fixture("ghsa", "not-found-empty-list.json"))
        raise AssertionError(f"unexpected host {host!r}")

    return handler


async def test_three_cves_through_all_three_adapters(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    findings = [_finding("CVE-2021-44228"), _finding("CVE-2023-4863"), _finding("CVE-1999-0095")]
    async with fixture_client(_live_router(load_fixture)) as client:
        results, metadata = await enrich_findings(findings, cache=cache, client=client)

    assert [r.finding.cve_id for r in results] == [f.cve_id for f in findings]

    log4shell = results[0].enrichment
    assert isinstance(log4shell.epss, EpssData) and log4shell.epss.score == 0.99999
    assert isinstance(log4shell.kev, KevData) and log4shell.kev.ransomware is True
    assert isinstance(log4shell.cvss, CvssData) and log4shell.cvss.severity == "CRITICAL"
    assert log4shell.cwes == ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]
    assert set(log4shell.provenance) == {"epss", "ghsa", "kev", "nvd", "osv", "exploits"}
    assert isinstance(log4shell.versions, VersionData)
    # Exploit index (bundled) knows Log4Shell — real ExploitData, not degraded.
    assert isinstance(log4shell.exploits, ExploitData) and log4shell.exploits.msf_modules

    webp = results[1].enrichment
    assert isinstance(webp.kev, KevData) and webp.kev.listed and not webp.kev.ransomware
    assert isinstance(webp.cvss, CvssData) and webp.cvss.base_score == 8.8

    sendmail = results[2].enrichment
    # Heterogeneous degradation: no EPSS row, not in KEV, v2-only CVSS, no OSV record.
    assert isinstance(sendmail.epss, Unavailable)
    assert sendmail.epss.reason is UnavailableReason.NOT_FOUND
    assert isinstance(sendmail.kev, KevData) and sendmail.kev.listed is False
    assert isinstance(sendmail.cvss, CvssData) and sendmail.cvss.base_score == 10.0
    assert isinstance(sendmail.versions, Unavailable)
    assert sendmail.versions.reason is UnavailableReason.NOT_FOUND

    assert metadata.sources == ["epss", "exploits", "ghsa", "kev", "nvd", "osv"]
    assert metadata.offline is False
    assert metadata.cache_hit_rate == {
        "epss": 0.0,
        "exploits": 0.0,
        "ghsa": 0.0,
        "kev": 0.0,
        "nvd": 0.0,
        "osv": 0.0,
    }
    assert any("epss: CVE-1999-0095" in d for d in metadata.degradations)


async def test_second_run_hits_cache(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    findings = [_finding("CVE-2021-44228")]
    async with fixture_client(_live_router(load_fixture)) as client:
        await enrich_findings(findings, cache=cache, client=client)
        _, metadata = await enrich_findings(findings, cache=cache, client=client)

    assert metadata.cache_hit_rate == {
        "epss": 1.0,
        "exploits": 0.0,  # snapshot-only: never counts as a cache hit
        "ghsa": 0.0,
        "kev": 1.0,
        "nvd": 1.0,
        "osv": 1.0,
    }


async def test_adapter_exception_degrades_never_crashes(
    cache: Cache, fixture_client: MakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    class CrashingAdapter(SourceAdapter):
        name = "epss"
        ttl = timedelta(hours=1)
        supports_offline = False

        async def fetch(self, cve_ids: list[str]) -> dict[str, SourceResult]:
            raise RuntimeError("adapter bug")

    monkeypatch.setattr(base, "_REGISTRY", {"epss": CrashingAdapter})

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no adapter should reach the network")

    async with fixture_client(handler) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2021-44228")], cache=cache, client=client
        )

    epss = results[0].enrichment.epss
    assert isinstance(epss, Unavailable)
    assert epss.reason is UnavailableReason.SOURCE_DOWN
    assert epss.detail is not None and "adapter raised" in epss.detail
    assert metadata.sources == ["epss"]
    assert len(metadata.degradations) == 1


async def test_offline_end_to_end_from_snapshots(cache: Cache, fixture_client: MakeClient) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline run must never touch the network")

    async with fixture_client(handler) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2021-44228")], cache=cache, client=client, offline=True
        )

    enrichment = results[0].enrichment
    assert isinstance(enrichment.epss, EpssData)  # bundled CSV snapshot
    assert isinstance(enrichment.kev, KevData) and enrichment.kev.listed  # bundled catalog
    assert isinstance(enrichment.cvss, Unavailable)  # NVD: cache-only, cold cache
    assert enrichment.cvss.reason is UnavailableReason.OFFLINE
    assert isinstance(enrichment.versions, Unavailable)  # OSV: cache-only, cold cache
    assert enrichment.versions.reason is UnavailableReason.OFFLINE
    assert isinstance(enrichment.advisory, Unavailable)  # GHSA: cache-only, cold cache
    assert enrichment.advisory.reason is UnavailableReason.OFFLINE
    # Exploit index is bundled, so it answers offline with real data.
    assert isinstance(enrichment.exploits, ExploitData) and enrichment.exploits.edb_ids
    assert metadata.offline is True


async def test_offline_poc_from_bundled_exploit_index(
    cache: Cache, fixture_client: MakeClient
) -> None:
    """CVE-2010-0017 is in the bundled exploit index but not KEV: offline, the
    resolver derives exploitation=poc from real ExploitData end-to-end."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline run must never touch the network")

    async with fixture_client(handler) as client:
        results, _ = await enrich_findings(
            [_finding("CVE-2010-0017")], cache=cache, client=client, offline=True
        )
        ranked = apply_tree(results, OrgContext(), load_bundled_tree())

    enrichment = results[0].enrichment
    assert isinstance(enrichment.kev, KevData) and enrichment.kev.listed is False
    assert isinstance(enrichment.exploits, ExploitData) and enrichment.exploits.msf_modules
    exploitation = ranked[0].verdict.path.steps[0]
    assert (exploitation.value, exploitation.value_source) == ("poc", "exploits")


def _sbom_router(load_fixture: LoadFixture) -> callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.osv.dev":
            if request.url.path == "/v1/querybatch":
                return httpx.Response(200, text=load_fixture("osv", "querybatch-npm-app.json"))
            if request.url.path == "/v1/vulns/GHSA-35jh-r3h4-6jhm":
                return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-with-cve.json"))
            return httpx.Response(404, text=load_fixture("osv", "not-found.json"))
        if host == "api.first.org":
            return httpx.Response(200, text=load_fixture("epss", "batch.json"))
        if host == "www.cisa.gov":
            return httpx.Response(200, text=load_fixture("kev", "catalog.json"))
        if host == "services.nvd.nist.gov":
            return httpx.Response(200, text=load_fixture("nvd", "not-found.json"))
        if host == "api.github.com":
            return httpx.Response(200, text=load_fixture("ghsa", "advisory-by-cve.json"))
        raise AssertionError(f"unexpected host {host!r}")

    return handler


async def test_sbom_end_to_end(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    sbom = FIXTURES_DIR / "sbom" / "npm-app.cdx.json"
    async with fixture_client(_sbom_router(load_fixture)) as client:
        results, metadata = await enrich_sbom(sbom, cache=cache, client=client)

    (result,) = results  # left-pad and the app itself are vuln-free
    finding = result.finding
    assert finding.cve_id == "CVE-2021-23337"
    assert finding.source is IngestSource.CYCLONEDX
    assert finding.package is not None
    assert finding.package.purl == "pkg:npm/lodash@4.17.20"
    assert "GHSA-35jh-r3h4-6jhm" in finding.aliases

    versions = result.enrichment.versions
    assert isinstance(versions, VersionData)
    assert "pkg:npm/lodash 4.17.21" in versions.fixed
    # Discovery already parsed and cached the record under the CVE key:
    # the enrichment fan-out's OSV call must be a cache hit, not a refetch.
    assert result.enrichment.provenance["osv"].cache_hit is True

    assert "sbom: skipped 1 component(s) without a purl" in metadata.degradations

    ranked = apply_tree(results, OrgContext(), load_bundled_tree())
    verdict = ranked[0].verdict
    assert verdict.tree_id == "cisa-deployer-v1"
    # Not KEV-listed and exploit data has no adapter yet: exploitation
    # falls to its default, so the verdict is visibly degraded.
    assert verdict.inputs_degraded is True


# --- GHSA-only input: pipeline alias resolution --------------------------------


def _ghsa_router(load_fixture: LoadFixture) -> callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.osv.dev":
            if request.url.path == "/v1/vulns/GHSA-35jh-r3h4-6jhm":
                return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-with-cve.json"))
            if request.url.path == "/v1/vulns/GHSA-mh6f-8j2x-4483":
                return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-no-cve.json"))
            return httpx.Response(404, text=load_fixture("osv", "not-found.json"))
        if host == "api.first.org":
            return httpx.Response(200, text=load_fixture("epss", "batch.json"))
        if host == "www.cisa.gov":
            return httpx.Response(200, text=load_fixture("kev", "catalog.json"))
        if host == "services.nvd.nist.gov":
            # The non-CVE guard must keep GHSA IDs off the wire entirely.
            assert "GHSA" not in request.url.params.get("cveId", "")
            return httpx.Response(200, text=load_fixture("nvd", "not-found.json"))
        if host == "api.github.com":
            if request.url.params.get("cve_id") == "CVE-2021-23337":
                return httpx.Response(200, text=load_fixture("ghsa", "advisory-by-cve.json"))
            if request.url.path.endswith("/GHSA-mh6f-8j2x-4483"):
                return httpx.Response(200, text=load_fixture("ghsa", "advisory-by-ghsa-id.json"))
            return httpx.Response(200, text=load_fixture("ghsa", "not-found-empty-list.json"))
        raise AssertionError(f"unexpected host {host!r}")

    return handler


async def test_grype_ghsa_only_end_to_end(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    """A Thunderbird-style scan: GHSA-native matches, no relatedVulnerabilities."""
    scan = FIXTURES_DIR / "grype" / "ghsa-only.json"
    async with fixture_client(_ghsa_router(load_fixture)) as client:
        results, metadata = await enrich_grype(str(scan), cache=cache, client=client)

    by_id = {r.finding.cve_id: r for r in results}
    assert set(by_id) == {"CVE-2021-23337", "GHSA-mh6f-8j2x-4483"}

    resolved = by_id["CVE-2021-23337"]
    assert "GHSA-35jh-r3h4-6jhm" in resolved.finding.aliases  # audit trail kept
    assert resolved.finding.package is not None
    assert resolved.finding.package.purl == "pkg:npm/lodash@4.17.20"
    # Resolution cached the record under the CVE key: the fan-out's OSV call
    # must be a cache hit, not a second request.
    assert resolved.enrichment.provenance["osv"].cache_hit is True
    versions = resolved.enrichment.versions
    assert isinstance(versions, VersionData) and "pkg:npm/lodash 4.17.21" in versions.fixed

    unresolved = by_id["GHSA-mh6f-8j2x-4483"]
    advisory = unresolved.enrichment.advisory  # GHSA answers natively for GHSA IDs
    assert isinstance(advisory, GhsaData) and "event-stream" in advisory.summary
    assert any("GHSA-mh6f-8j2x-4483 has no CVE alias" in d for d in metadata.degradations)
    # CVE-only sources answer honestly — not a false "no"/"none".
    for field in (
        unresolved.enrichment.kev,
        unresolved.enrichment.exploits,
        unresolved.enrichment.epss,
        unresolved.enrichment.cvss,
    ):
        assert isinstance(field, Unavailable)
        assert field.reason is UnavailableReason.NOT_FOUND

    # SSVC honesty: exploitation falls to the tree default and the verdict is
    # visibly degraded, instead of a confident "none [kev+exploits]".
    ranked = apply_tree([unresolved], OrgContext(), load_bundled_tree())
    exploitation = ranked[0].verdict.path.steps[0]
    assert exploitation.value_source == "default"
    assert ranked[0].verdict.inputs_degraded is True


async def test_dedup_after_resolution_merges_ghsa_with_its_cve(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    findings = [_finding("GHSA-35jh-r3h4-6jhm"), _finding("CVE-2021-23337")]
    async with fixture_client(_ghsa_router(load_fixture)) as client:
        results, _ = await enrich_findings(findings, cache=cache, client=client)

    (result,) = results  # one vulnerability, not two findings
    assert result.finding.cve_id == "CVE-2021-23337"
    assert "GHSA-35jh-r3h4-6jhm" in result.finding.aliases


async def test_offline_resolution_keeps_ghsa_and_notes_it(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline run must never touch the network")

    async with fixture_client(handler) as client:
        results, metadata = await enrich_findings(
            [_finding("GHSA-mh6f-8j2x-4483")], cache=cache, client=client, offline=True
        )

    assert results[0].finding.cve_id == "GHSA-mh6f-8j2x-4483"
    assert any("not alias-resolved (offline" in d for d in metadata.degradations)


# --- OSV/GHSA keep-both merge -------------------------------------------------


_OSV_RANGES = VersionData(affected=["pkg:npm/lodash <4.17.21"], fixed=["pkg:npm/lodash 4.17.21"])
_GHSA_SAME = GhsaData(
    ghsa_id="GHSA-35jh-r3h4-6jhm", severity="high", summary="s", versions=_OSV_RANGES
)
_GHSA_DIFFERENT = GhsaData(
    ghsa_id="GHSA-35jh-r3h4-6jhm",
    severity="high",
    summary="s",
    versions=VersionData(affected=["pkg:npm/lodash <4.17.22"], fixed=["pkg:npm/lodash 4.17.22"]),
)
_EMPTY = VersionData()
_DOWN = Unavailable(reason=UnavailableReason.SOURCE_DOWN)


def test_merge_versions_osv_wins_and_agreement_is_silent() -> None:
    assert _merge_versions("CVE-1", _OSV_RANGES, _GHSA_SAME) == (_OSV_RANGES, None)


def test_merge_versions_disagreement_uses_osv_and_notes_it() -> None:
    versions, note = _merge_versions("CVE-2021-23337", _OSV_RANGES, _GHSA_DIFFERENT)
    assert versions == _OSV_RANGES
    assert note == "ghsa: CVE-2021-23337 version ranges differ from osv (osv used)"


def test_merge_versions_ghsa_fills_when_osv_empty_or_unavailable() -> None:
    assert _merge_versions("CVE-1", _EMPTY, _GHSA_DIFFERENT) == (
        _GHSA_DIFFERENT.versions,
        None,
    )
    assert _merge_versions("CVE-1", _DOWN, _GHSA_DIFFERENT) == (_GHSA_DIFFERENT.versions, None)


def test_merge_versions_nothing_available_keeps_osv_degradation() -> None:
    assert _merge_versions("CVE-1", _DOWN, _DOWN) == (_DOWN, None)
    assert _merge_versions("CVE-1", _EMPTY, _DOWN) == (_EMPTY, None)


async def test_ghsa_fills_canonical_versions_when_osv_has_only_git_ranges(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.osv.dev":
            # The CVE-native OSV record: GIT commit ranges only → empty VersionData.
            return httpx.Response(200, text=load_fixture("osv", "vuln-cve-record.json"))
        if host == "api.github.com":
            return httpx.Response(200, text=load_fixture("ghsa", "advisory-by-cve.json"))
        if host == "api.first.org":
            return httpx.Response(200, text=load_fixture("epss", "batch.json"))
        if host == "www.cisa.gov":
            return httpx.Response(200, text=load_fixture("kev", "catalog.json"))
        return httpx.Response(200, text=load_fixture("nvd", "not-found.json"))

    async with fixture_client(handler) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2021-23337")], cache=cache, client=client
        )

    enrichment = results[0].enrichment
    assert isinstance(enrichment.versions, VersionData)
    assert "pkg:npm/lodash <4.17.21" in enrichment.versions.affected  # GHSA's ranges
    assert isinstance(enrichment.advisory, GhsaData)
    assert enrichment.advisory.summary == "Command Injection in lodash"
    assert not any("version ranges differ" in d for d in metadata.degradations)


async def test_osv_ghsa_disagreement_is_recorded_not_silent(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    import json

    # The recorded advisory, with one patched version altered so the two
    # sources genuinely disagree — exercises the conflict-note plumbing.
    tweaked = json.loads(load_fixture("ghsa", "advisory-by-cve.json"))
    tweaked[0]["vulnerabilities"][0]["first_patched_version"] = "4.17.22"
    tweaked[0]["vulnerabilities"][0]["vulnerable_version_range"] = "< 4.17.22"

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.osv.dev":
            # The GHSA-flavored OSV record: full SEMVER/ECOSYSTEM ranges.
            return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-with-cve.json"))
        if host == "api.github.com":
            return httpx.Response(200, text=json.dumps(tweaked))
        if host == "api.first.org":
            return httpx.Response(200, text=load_fixture("epss", "batch.json"))
        if host == "www.cisa.gov":
            return httpx.Response(200, text=load_fixture("kev", "catalog.json"))
        return httpx.Response(200, text=load_fixture("nvd", "not-found.json"))

    async with fixture_client(handler) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2021-23337")], cache=cache, client=client
        )

    enrichment = results[0].enrichment
    assert isinstance(enrichment.versions, VersionData)
    assert "pkg:npm/lodash 4.17.21" in enrichment.versions.fixed  # OSV used
    assert isinstance(enrichment.advisory, GhsaData)
    assert "pkg:npm/lodash 4.17.22" in enrichment.advisory.versions.fixed  # GHSA kept
    assert "ghsa: CVE-2021-23337 version ranges differ from osv (osv used)" in metadata.degradations


async def test_sbom_malformed_is_hard_error(cache: Cache, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(IngestError, match="not valid JSON"):
        await enrich_sbom(bad, cache=cache)


async def test_duplicate_findings_fetch_once_but_answer_each(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    findings = [_finding("CVE-2021-44228"), _finding("CVE-2021-44228")]
    async with fixture_client(_live_router(load_fixture)) as client:
        results, _ = await enrich_findings(findings, cache=cache, client=client)

    assert len(results) == 2
    assert results[0].enrichment == results[1].enrichment


# --- progress phases ------------------------------------------------------------


class _FakeReporter:
    """Records phases and advance totals; satisfies ProgressReporter."""

    def __init__(self) -> None:
        self.phases: dict[str, int | None] = {}
        self.advances: dict[str, int] = {}

    def add_phase(self, name: str, total: int | None) -> Callable[[int], None]:
        self.phases[name] = total

        def advance(count: int) -> None:
            self.advances[name] = self.advances.get(name, 0) + count

        return advance


async def test_progress_phases_cover_resolution_and_every_source(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    reporter = _FakeReporter()
    async with fixture_client(_ghsa_router(load_fixture)) as client:
        await enrich_findings(
            [_finding("GHSA-35jh-r3h4-6jhm")], cache=cache, client=client, progress=reporter
        )

    assert reporter.phases["resolve ids"] == 1
    assert reporter.advances["resolve ids"] == 1
    for source in ("epss", "exploits", "ghsa", "kev", "nvd", "osv"):
        assert reporter.phases[source] == 1  # totals keyed off post-resolution IDs
        assert reporter.advances[source] == 1  # every adapter reported to completion


async def test_no_resolve_phase_for_pure_cve_input(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    reporter = _FakeReporter()
    async with fixture_client(_live_router(load_fixture)) as client:
        await enrich_findings(
            [_finding("CVE-2021-44228")], cache=cache, client=client, progress=reporter
        )
    assert "resolve ids" not in reporter.phases


async def test_credentials_reach_only_their_adapter(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VULNCTL_NVD_API_KEY", raising=False)
    monkeypatch.delenv("VULNCTL_GITHUB_TOKEN", raising=False)
    route = _live_router(load_fixture)
    headers: dict[str, set[str | None]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        headers.setdefault(host, set()).add(
            request.headers.get("apiKey") or request.headers.get("Authorization")
        )
        return route(request)

    async with fixture_client(handler) as client:
        await enrich_findings(
            [_finding("CVE-2021-44228")],
            cache=cache,
            client=client,
            credentials={"nvd": "nvd-key-not-real"},
        )

    assert headers["services.nvd.nist.gov"] == {"nvd-key-not-real"}
    assert headers["api.github.com"] == {None}  # the NVD key never leaks to GitHub
    assert headers["api.first.org"] == {None}


async def test_total_outage_ranks_no_lower_than_offline(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2021-44228")], cache=cache, client=client
        )
    (ranked,) = apply_tree(results, OrgContext(), load_bundled_tree())
    assert ranked.verdict.decision.value == "act"
    assert any(d.startswith("kev: feed unreachable; used the") for d in metadata.degradations)


async def test_failed_alias_resolution_is_unchecked_but_no_alias_is_not(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    ids = [_finding("GHSA-mh6f-8j2x-4483")]
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        _, down = await enrich_findings(ids, cache=cache, client=client)
    assert down.unchecked == ["GHSA-mh6f-8j2x-4483"]  # it may well have a CVE

    async with fixture_client(_ghsa_router(load_fixture)) as client:
        _, answered = await enrich_findings(ids, cache=cache, client=client)
    assert answered.unchecked == []


async def test_scanner_advisory_bundling_cves_fans_out(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/vulns/DLA-3942-1":
            return httpx.Response(200, text=load_fixture("osv", "vuln-debian-advisory.json"))
        return httpx.Response(404)

    async with fixture_client(handler) as client:
        results, _ = await enrich_findings(
            [_finding("DLA-3942-1")],
            cache=cache,
            client=client,
            credentials={"nvd": "test-key"},  # six lookups would trip the unkeyed rate limit
        )
    assert len(results) == 6
    assert all(r.finding.cve_id.startswith("CVE-") for r in results)
    assert all("DLA-3942-1" in r.finding.aliases for r in results)


def test_name_spelling_is_not_a_version_conflict() -> None:
    osv = VersionData(
        affected=["pkg:npm/%40babel/traverse <7.23.2", "pkg:pypi/jinja2 <2.11.3"],
        fixed=["pkg:npm/%40babel/traverse 7.23.2"],
    )
    ghsa = VersionData(
        affected=["pkg:npm/@babel/traverse <7.23.2", "pkg:pypi/Jinja2 <2.11.3"],
        fixed=["pkg:npm/@babel/traverse 7.23.2"],
    )
    advisory = GhsaData(ghsa_id="GHSA-x", severity="high", summary="", versions=ghsa)
    assert _merge_versions("CVE-1", osv, advisory) == (osv, None)


async def test_gate_does_not_pass_on_an_outdated_kev_catalog(
    cache: Cache, fixture_client: MakeClient
) -> None:
    # In the live feed this CVE could be listed; the bundled copy can't say.
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        results, metadata = await enrich_findings(
            [_finding("CVE-2099-0001")], cache=cache, client=client
        )
    ranked = apply_tree(results, OrgContext(), load_bundled_tree())
    args = (ranked, metadata, OrgContext(), load_bundled_tree(), Decision.ACT)
    assert gate_exit_code(*args)[0] == 3


async def test_offline_unresolved_ghsa_is_unchecked(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        _, metadata = await enrich_findings(
            [_finding("GHSA-mh6f-8j2x-4483")], cache=cache, client=client, offline=True
        )
    assert metadata.unchecked == ["GHSA-mh6f-8j2x-4483"]
