"""OSV adapter tests, driven entirely by recorded fixtures.

The querybatch fixture was recorded for the five packages in ``PACKAGES``
below (in that order) and trimmed to one vulnerability per package so each
detail record has its own fixture.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from conftest import LoadFixture, MakeClient
from vulnctl.adapters.osv import (
    OsvAdapter,
    _canonical_id,
    _merge_versions,
    _package_lookup,
    _parse_versions,
    _split_purl,
)
from vulnctl.cache import Cache
from vulnctl.models import PackageRef, Unavailable, UnavailableReason, VersionData

# Order matches the recorded querybatch fixture.
PACKAGES = [
    PackageRef(purl="pkg:npm/lodash", version="4.17.20"),
    PackageRef(purl="pkg:pypi/jinja2", version="2.4.1"),
    PackageRef(purl="pkg:golang/github.com/gin-gonic/gin", version="1.5.0"),
    PackageRef(purl="pkg:npm/left-pad", version="1.3.0"),
    PackageRef(purl="pkg:npm/event-stream", version="3.3.6"),
]

_VULN_FIXTURES = {
    "GHSA-35jh-r3h4-6jhm": "vuln-ghsa-with-cve.json",  # lodash; alias CVE-2021-23337
    "PYSEC-2021-66": "vuln-pypi.json",  # jinja2; alias CVE-2020-28493
    "GHSA-h395-qcrw-5vmq": "vuln-go.json",  # gin; alias CVE-2020-28483
    "GHSA-mh6f-8j2x-4483": "vuln-ghsa-no-cve.json",  # event-stream; no CVE alias
    "CVE-2021-23337": "vuln-cve-record.json",  # CVE-native record, GIT ranges only
}


@pytest.fixture
def cache(tmp_path: Path) -> Cache:
    return Cache(path=tmp_path / "cache.db")


class Router:
    """Route querybatch POSTs and per-vuln GETs to recorded fixtures."""

    def __init__(self, load_fixture: LoadFixture, *, detail_status: int = 200) -> None:
        self._load = load_fixture
        self._detail_status = detail_status
        self.querybatch_calls = 0
        self.detail_calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.osv.dev"
        if request.url.path == "/v1/querybatch":
            self.querybatch_calls += 1
            return httpx.Response(200, text=self._load("osv", "querybatch.json"))
        if request.url.path.startswith("/v1/vulns/"):
            self.detail_calls += 1
            if self._detail_status != 200:
                return httpx.Response(self._detail_status)
            vuln_id = request.url.path.rsplit("/", 1)[1]
            name = _VULN_FIXTURES.get(vuln_id)
            if name is None:
                return httpx.Response(404, text=self._load("osv", "not-found.json"))
            return httpx.Response(200, text=self._load("osv", name))
        raise AssertionError(f"unexpected path {request.url.path!r}")


# --- fetch(): the standard enrichment contract ---------------------------------


async def test_fetch_returns_version_ranges(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["GHSA-35jh-r3h4-6jhm"])

    data = results["GHSA-35jh-r3h4-6jhm"].data
    assert isinstance(data, VersionData)
    assert "pkg:npm/lodash <4.17.21" in data.affected
    assert "pkg:npm/lodash 4.17.21" in data.fixed


async def test_fetch_rejects_malformed_ids_without_a_request(
    cache: Cache, fixture_client: MakeClient
) -> None:
    # IDs from scanner files are embedded in the request path; anything that
    # could steer the URL (slashes, dot segments, spaces) must never reach
    # the network — it degrades to not_found instead.
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("malformed IDs must not produce a request")

    malformed = ["../../evil", "x/y", "CVE 2021", ""]
    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(malformed)

    for vuln_id in malformed:
        data = results[vuln_id].data
        assert isinstance(data, Unavailable)
        assert data.reason is UnavailableReason.NOT_FOUND


async def test_fetch_cve_native_record_with_only_git_ranges_is_empty_not_unavailable(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    # The CVE-native record publishes only GIT commit ranges, which are
    # skipped: an empty VersionData is a real answer, distinct from Unavailable.
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-23337"])

    data = results["CVE-2021-23337"].data
    assert isinstance(data, VersionData)
    assert data.affected == []
    assert data.fixed == []


async def test_fetch_unknown_id_is_not_found(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["CVE-9999-99999"])

    data = results["CVE-9999-99999"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.NOT_FOUND


async def test_fetch_caches(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    router = Router(load_fixture)
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        first = await adapter.fetch(["GHSA-35jh-r3h4-6jhm"])
        second = await adapter.fetch(["GHSA-35jh-r3h4-6jhm"])

    assert router.detail_calls == 1
    assert first["GHSA-35jh-r3h4-6jhm"].meta.cache_hit is False
    assert second["GHSA-35jh-r3h4-6jhm"].meta.cache_hit is True
    assert second["GHSA-35jh-r3h4-6jhm"].data == first["GHSA-35jh-r3h4-6jhm"].data


async def test_fetch_offline_cold_cache_degrades(cache: Cache, fixture_client: MakeClient) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must never touch the network")

    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache, offline=True)
        results = await adapter.fetch(["CVE-2021-23337"])

    data = results["CVE-2021-23337"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.OFFLINE


async def test_fetch_rate_limited(cache: Cache, fixture_client: MakeClient) -> None:
    async with fixture_client(lambda request: httpx.Response(429)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-23337"])

    data = results["CVE-2021-23337"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.RATE_LIMITED


async def test_fetch_server_error_degrades_to_source_down(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-23337"])

    data = results["CVE-2021-23337"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN


async def test_fetch_malformed_response_degrades(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    body = load_fixture("osv", "malformed.json")
    async with fixture_client(lambda request: httpx.Response(200, text=body)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-23337"])

    data = results["CVE-2021-23337"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN


async def test_fetch_oversized_response_degrades(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnctl.adapters import base

    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 16)
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.fetch(["GHSA-35jh-r3h4-6jhm"])

    data = results["GHSA-35jh-r3h4-6jhm"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN


# --- query_packages(): the SBOM discovery path ----------------------------------


async def test_query_packages_across_ecosystems(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.query_packages(PACKAGES)

    assert [r.package for r in results] == PACKAGES

    lodash = results[0]
    assert lodash.unavailable is None
    (vuln,) = lodash.vulns
    assert vuln.canonical_id == "CVE-2021-23337"
    assert vuln.native_id == "GHSA-35jh-r3h4-6jhm"
    assert "GHSA-35jh-r3h4-6jhm" in vuln.aliases
    assert isinstance(vuln.versions, VersionData)
    assert "pkg:npm/lodash 4.17.21" in vuln.versions.fixed

    jinja2 = results[1]
    (vuln,) = jinja2.vulns
    assert vuln.canonical_id == "CVE-2020-28493"
    assert vuln.native_id == "PYSEC-2021-66"
    assert "GHSA-g3rq-g295-4j3m" in vuln.aliases

    gin = results[2]
    (vuln,) = gin.vulns
    assert vuln.canonical_id == "CVE-2020-28483"
    assert isinstance(vuln.versions, VersionData)

    left_pad = results[3]
    assert left_pad.vulns == []  # zero vulns is a real answer, not a degradation
    assert left_pad.unavailable is None

    event_stream = results[4]
    (vuln,) = event_stream.vulns
    # No CVE alias exists: the native GHSA ID is kept as canonical.
    assert vuln.canonical_id == "GHSA-mh6f-8j2x-4483"
    assert vuln.native_id == "GHSA-mh6f-8j2x-4483"
    assert vuln.aliases == []


async def test_query_packages_caches_through_to_fetch(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    router = Router(load_fixture)
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        await adapter.query_packages(PACKAGES)
        detail_calls = router.detail_calls
        # The discovery pass already parsed and cached version data under the
        # canonical CVE ID — the pipeline's fetch() must not refetch it.
        results = await adapter.fetch(["CVE-2021-23337"])

    assert router.detail_calls == detail_calls
    assert results["CVE-2021-23337"].meta.cache_hit is True
    data = results["CVE-2021-23337"].data
    assert isinstance(data, VersionData)
    assert "pkg:npm/lodash 4.17.21" in data.fixed


async def test_query_packages_second_run_is_fully_cached(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    router = Router(load_fixture)
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        first = await adapter.query_packages(PACKAGES)
        querybatch_calls, detail_calls = router.querybatch_calls, router.detail_calls
        second = await adapter.query_packages(PACKAGES)

    assert (router.querybatch_calls, router.detail_calls) == (querybatch_calls, detail_calls)
    assert second == first


async def test_query_packages_offline_cold_cache_degrades(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must never touch the network")

    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache, offline=True)
        results = await adapter.query_packages(PACKAGES)

    for result in results:
        assert result.vulns == []
        assert isinstance(result.unavailable, Unavailable)
        assert result.unavailable.reason is UnavailableReason.OFFLINE


async def test_query_packages_offline_warm_cache_answers(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        online = await adapter.query_packages(PACKAGES)

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must never touch the network")

    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache, offline=True)
        offline = await adapter.query_packages(PACKAGES)

    assert offline == online


async def test_query_packages_querybatch_down_degrades_every_package(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(503)) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.query_packages(PACKAGES)

    for result in results:
        assert isinstance(result.unavailable, Unavailable)
        assert result.unavailable.reason is UnavailableReason.SOURCE_DOWN


async def test_query_packages_detail_failure_keeps_vuln_degraded(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    router = Router(load_fixture, detail_status=503)
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.query_packages(PACKAGES)

    (vuln,) = results[0].vulns
    # Without the detail record no alias is known — the native ID stands in.
    assert vuln.canonical_id == "GHSA-35jh-r3h4-6jhm"
    assert isinstance(vuln.versions, Unavailable)
    assert vuln.versions.reason is UnavailableReason.SOURCE_DOWN


async def test_query_packages_versionless_package_is_not_found(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("a versionless package must not be queried")

    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.query_packages([PackageRef(purl="pkg:npm/lodash")])

    assert isinstance(results[0].unavailable, Unavailable)
    assert results[0].unavailable.reason is UnavailableReason.NOT_FOUND


async def test_query_packages_version_embedded_in_purl(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    embedded = [PackageRef(purl=f"{p.purl}@{p.version}") for p in PACKAGES]
    router = Router(load_fixture)

    def routed(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            assert queries == [
                {"package": {"purl": p.purl}, "version": p.version} for p in PACKAGES
            ]
        return router(request)

    async with fixture_client(routed) as client:
        adapter = OsvAdapter(client, cache)
        results = await adapter.query_packages(embedded)

    assert results[0].vulns[0].canonical_id == "CVE-2021-23337"


# --- pure helpers ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("package", "expected"),
    [
        (PackageRef(purl="pkg:npm/lodash", version="4.17.20"), ("pkg:npm/lodash", "4.17.20")),
        (PackageRef(purl="pkg:npm/lodash@4.17.20"), ("pkg:npm/lodash", "4.17.20")),
        # An explicit version wins over one embedded in the purl.
        (PackageRef(purl="pkg:npm/lodash@1.0.0", version="4.17.20"), ("pkg:npm/lodash", "4.17.20")),
        # Unencoded npm scope: the @ is not a version separator.
        (PackageRef(purl="pkg:npm/@angular/core"), ("pkg:npm/@angular/core", None)),
        (PackageRef(purl="pkg:npm/@angular/core@1.2.3"), ("pkg:npm/@angular/core", "1.2.3")),
        # Qualifiers and subpaths are stripped before the version split.
        (
            PackageRef(purl="pkg:deb/debian/curl@7.50.3-1?arch=i386"),
            ("pkg:deb/debian/curl", "7.50.3-1"),
        ),
        (PackageRef(purl="pkg:npm/lodash"), ("pkg:npm/lodash", None)),
    ],
)
def test_split_purl(package: PackageRef, expected: tuple[str, str | None]) -> None:
    assert _split_purl(package) == expected


@pytest.mark.parametrize(
    ("native_id", "aliases", "expected"),
    [
        ("CVE-2021-23337", ["GHSA-35jh-r3h4-6jhm"], "CVE-2021-23337"),
        ("GHSA-35jh-r3h4-6jhm", ["CVE-2021-23337"], "CVE-2021-23337"),
        # Multiple CVE aliases: pick the lexically first for determinism.
        ("GHSA-x", ["CVE-2021-2222", "CVE-2021-1111"], "CVE-2021-1111"),
        ("GHSA-mh6f-8j2x-4483", [], "GHSA-mh6f-8j2x-4483"),
        ("PYSEC-2021-66", ["SNYK-PYTHON-JINJA2-1012994"], "PYSEC-2021-66"),
        ("cve-2021-23337", [], "CVE-2021-23337"),  # normalized to uppercase
    ],
)
def test_canonical_id(native_id: str, aliases: list[str], expected: str) -> None:
    assert _canonical_id(native_id, aliases) == expected


def test_parse_versions_open_ended_and_last_affected_ranges() -> None:
    record = {
        "affected": [
            {
                "package": {"name": "demo", "purl": "pkg:pypi/demo"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}]},
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"last_affected": "1.9"}],
                    },
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]},
                ],
            }
        ]
    }
    data = _parse_versions(record)
    assert data.affected == ["pkg:pypi/demo >=2.0", "pkg:pypi/demo <=1.9"]
    assert data.fixed == []  # GIT ranges are skipped; no ecosystem fix published


def test_parse_versions_all_versions_when_no_bound() -> None:
    record = {"affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    assert _parse_versions(record).affected == ["all versions"]


def test_parse_versions_tolerates_garbage() -> None:
    record = {
        "affected": [
            42,
            {"package": [], "ranges": {"type": "ECOSYSTEM"}},
            {"ranges": [{"type": "ECOSYSTEM", "events": ["nope", {"introduced": "1"}]}]},
        ]
    }
    assert _parse_versions(record) == VersionData(affected=[">=1"], fixed=[])


# --- resolve_ids(): the pipeline's CLI/Grype alias-resolution surface ----------


async def test_resolve_ids_maps_ghsa_to_cve_and_caches_both_keys(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    router = Router(load_fixture)
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        resolved = await adapter.resolve_ids(["GHSA-35jh-r3h4-6jhm", "GHSA-mh6f-8j2x-4483"])

    with_cve = resolved["GHSA-35jh-r3h4-6jhm"]
    assert with_cve.canonical_id == "CVE-2021-23337"
    assert "GHSA-35jh-r3h4-6jhm" in with_cve.aliases
    no_cve = resolved["GHSA-mh6f-8j2x-4483"]
    assert no_cve.canonical_id == "GHSA-mh6f-8j2x-4483"
    assert isinstance(no_cve.versions, VersionData)

    # The canonical-key cache-write makes a later fetch() a cache hit.
    async with fixture_client(router) as client:
        adapter = OsvAdapter(client, cache)
        fetched = await adapter.fetch(["CVE-2021-23337"])
    assert fetched["CVE-2021-23337"].meta.cache_hit is True
    assert router.detail_calls == 2  # both from the resolve pass; fetch added none


async def test_resolve_ids_offline_cold_cache_keeps_native_id_degraded(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline resolution must not touch the network")

    async with fixture_client(handler) as client:
        adapter = OsvAdapter(client, cache, offline=True)
        resolved = await adapter.resolve_ids(["GHSA-35jh-r3h4-6jhm"])

    answer = resolved["GHSA-35jh-r3h4-6jhm"]
    assert answer.canonical_id == "GHSA-35jh-r3h4-6jhm"
    assert isinstance(answer.versions, Unavailable)
    assert answer.versions.reason is UnavailableReason.OFFLINE


async def test_progress_advances_sum_to_requested_ids(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    calls: list[int] = []
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        adapter.progress = calls.append
        await adapter.fetch(["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"])
    assert sum(calls) == 2

    # resolve_ids keeps the same invariant on its own instance; this second
    # pass answers one ID from cache and fetches the other.
    calls.clear()
    async with fixture_client(Router(load_fixture)) as client:
        adapter = OsvAdapter(client, cache)
        adapter.progress = calls.append
        await adapter.resolve_ids(["GHSA-35jh-r3h4-6jhm", "GHSA-mh6f-8j2x-4483"])
    assert sum(calls) == 2


# --- distro packages -------------------------------------------------------------

_DISTRO_FIXTURES = {
    "DEBIAN-CVE-2021-4034": "vuln-debian-cve.json",
    "DLA-3942-1": "vuln-debian-advisory.json",  # one advisory, six CVEs
}


def _distro_handler(
    load_fixture: LoadFixture, ids: list[str]
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": i} for i in ids]}]})
        name = _DISTRO_FIXTURES[request.url.path.rsplit("/", 1)[1]]
        return httpx.Response(200, text=load_fixture("osv", name))

    return handler


async def test_distro_record_resolves_to_its_upstream_cve(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    # Distro records leave ``aliases`` empty. Read as "no CVE", PwnKit would
    # never match KEV, EPSS, or NVD.
    polkit = PackageRef(purl="pkg:deb/debian/policykit-1?distro=debian-12", version="0.105-31")
    async with fixture_client(_distro_handler(load_fixture, ["DEBIAN-CVE-2021-4034"])) as client:
        adapter = OsvAdapter(client, cache)
        (answer,) = await adapter.query_packages([polkit])
        fetched = await adapter.fetch(["CVE-2021-4034"])

    (vuln,) = answer.vulns
    assert vuln.canonical_id == "CVE-2021-4034"
    assert vuln.aliases == ["DEBIAN-CVE-2021-4034"]
    assert vuln.bundled == []
    versions = fetched["CVE-2021-4034"].data
    assert isinstance(versions, VersionData)
    assert versions.fixed[0] == "pkg:deb/debian/policykit-1?distro=debian-12 0.105-31.1"


async def test_advisory_bundling_several_cves_carries_them_all(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    openssl = PackageRef(purl="pkg:deb/debian/openssl?distro=debian-11", version="1.1.1n-0")
    async with fixture_client(_distro_handler(load_fixture, ["DLA-3942-1"])) as client:
        adapter = OsvAdapter(client, cache)
        (answer,) = await adapter.query_packages([openssl])
        fetched = await adapter.fetch(["CVE-2024-9143"])

    (vuln,) = answer.vulns
    assert vuln.canonical_id == "CVE-2023-5678"
    assert vuln.bundled == [
        "CVE-2024-0727",
        "CVE-2024-2511",
        "CVE-2024-4741",
        "CVE-2024-5535",
        "CVE-2024-9143",
    ]
    assert fetched["CVE-2024-9143"].meta.cache_hit is True  # cached under every CVE


_ROCKY = "pkg:rpm/rocky/openssl-libs?epoch=1&distro=rocky-9.4&upstream=openssl-3.0.7-1.el9.src.rpm"


def _by_purl(purl: str, version: str) -> dict[str, object]:
    return {"package": {"purl": purl}, "version": version}


def _by_name(name: str, ecosystem: str, version: str) -> dict[str, object]:
    return {"package": {"name": name, "ecosystem": ecosystem}, "version": version}


@pytest.mark.parametrize(
    ("purl", "version", "queries"),
    [
        # Binary package → source package, scoped to the release.
        (
            "pkg:deb/debian/libssl1.1?arch=amd64&upstream=openssl&distro=debian-11",
            "1.1.1n-0",
            [_by_purl("pkg:deb/debian/openssl?distro=debian-11", "1.1.1n-0")],
        ),
        # The source package can carry its own version.
        (
            "pkg:deb/ubuntu/libgcc-s1?upstream=gcc-12%4012.3.0-1&distro=ubuntu-22.04",
            "12.3.0-1ubuntu1",
            [_by_purl("pkg:deb/ubuntu/gcc-12?distro=ubuntu-22.04", "12.3.0-1")],
        ),
        # OSV answers "none" for a release it can't parse: ask about all of them.
        (
            "pkg:deb/debian/sudo?distro=debian-sid",
            "1.9",
            [_by_purl("pkg:deb/debian/sudo", "1.9")],
        ),
        (
            "pkg:apk/alpine/libssl3?upstream=openssl&distro=alpine-3.17.0",
            "3.0.7-r0",
            [_by_name("openssl", "Alpine:v3.17", "3.0.7-r0")],
        ),
        (
            "pkg:apk/wolfi/libssl3?upstream=openssl",
            "3.0.7-r0",
            [
                _by_purl("pkg:apk/wolfi/openssl", "3.0.7-r0"),
                _by_purl("pkg:apk/wolfi/libssl3", "3.0.7-r0"),
            ],
        ),
        # Rocky advisories may list only one of the two names, so ask for both.
        (
            _ROCKY,
            "3.0.7-1.el9",
            [
                _by_name("openssl", "Rocky Linux:9", "1:3.0.7-1.el9"),
                _by_name("openssl-libs", "Rocky Linux:9", "1:3.0.7-1.el9"),
            ],
        ),
        # An epoch already in the version is not added again.
        ("pkg:rpm/rocky/sudo?epoch=1", "1:2", [_by_purl("pkg:rpm/rocky-linux/sudo", "1:2")]),
        # AlmaLinux and Red Hat list binaries; the source name can match nothing.
        (
            "pkg:rpm/almalinux/python3-libs?distro=almalinux-9.1&upstream=python3.9-3.9.10-1.el9.src.rpm",
            "3.9.10-1.el9",
            [_by_name("python3-libs", "AlmaLinux:9", "3.9.10-1.el9")],
        ),
        ("pkg:rpm/alma/openssl", "1:3", [_by_purl("pkg:rpm/almalinux/openssl", "1:3")]),
        (
            "pkg:rpm/redhat/openssl-libs?distro=rhel-8.5&upstream=openssl-1.1.1-1.el8.src.rpm",
            "1:1.1.1-1.el8",
            [_by_purl("pkg:rpm/redhat/openssl-libs", "1:1.1.1-1.el8")],
        ),
        # SUSE lists sources only, and SBOM tools spell its namespace several ways.
        (
            "pkg:rpm/sles/libopenssl3?distro=sles-15.5&upstream=openssl-3-3.0.8-1.src.rpm",
            "3.0.8-1",
            [_by_purl("pkg:rpm/suse/openssl-3", "3.0.8-1")],
        ),
        (
            "pkg:rpm/opensuse.leap/sudo",
            "1.9",
            [_by_purl("pkg:rpm/opensuse/sudo", "1.9")],
        ),
    ],
)
def test_os_packages_are_queried_the_way_osv_indexes_them(
    purl: str, version: str, queries: list[dict[str, object]]
) -> None:
    ref = PackageRef(purl=purl, version=version)
    lookup = _package_lookup(ref, *_split(ref))
    assert not isinstance(lookup, Unavailable)
    assert list(lookup.queries.values()) == queries


def test_source_stated_outside_the_purl_is_used() -> None:
    ref = PackageRef(
        purl="pkg:deb/debian/libssl1.1?distro=debian-11", version="1", source="openssl@1.1.1n-0"
    )
    lookup = _package_lookup(ref, *_split(ref))
    assert not isinstance(lookup, Unavailable)
    assert lookup.unsure is None
    assert list(lookup.queries.values()) == [
        _by_purl("pkg:deb/debian/openssl?distro=debian-11", "1.1.1n-0")
    ]


def _split(ref: PackageRef) -> tuple[str, str]:
    base, version = _split_purl(ref)
    assert version is not None
    return base, version


async def test_alpine_without_a_release_is_unavailable(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("nothing here is worth asking OSV")

    package = PackageRef(purl="pkg:apk/alpine/openssl", version="3.0.7-r0")
    async with fixture_client(handler) as client:
        (result,) = await OsvAdapter(client, cache).query_packages([package])
    assert result.unavailable is not None
    assert result.unqueryable is False


@pytest.mark.parametrize(
    ("purl", "conclusive"),
    [
        ("pkg:deb/debian/libssl1.1?distro=debian-11&upstream=openssl", True),
        ("pkg:deb/debian/libssl1.1?distro=debian-11", False),  # may be a binary's name
        ("pkg:deb/kali/sudo?upstream=sudo", False),  # OSV may not know the distro
        ("pkg:rpm/amzn/openssl?distro=amzn-2", False),
        ("pkg:rpm/sles/libcurl4?distro=sles-15.5", False),
        ("pkg:rpm/redhat/openssl-libs", True),
        ("pkg:npm/lodash", True),
    ],
)
async def test_an_empty_answer_counts_only_if_osv_would_know(
    cache: Cache, fixture_client: MakeClient, purl: str, conclusive: bool
) -> None:
    def empty(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        return httpx.Response(200, json={"results": [{}] * len(queries)})

    package = PackageRef(purl=purl, version="1")
    async with fixture_client(empty) as client:
        for _ in range(2):  # the second answer comes from the cache
            (result,) = await OsvAdapter(client, cache).query_packages([package])
            assert (result.unavailable is None) is conclusive


async def test_unlisted_distro_is_still_looked_up(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_distro_handler(load_fixture, ["DEBIAN-CVE-2021-4034"])) as client:
        (result,) = await OsvAdapter(client, cache).query_packages(
            [PackageRef(purl="pkg:deb/echo/policykit-1", version="1")]
        )
    assert result.unavailable is None
    assert [v.canonical_id for v in result.vulns] == ["CVE-2021-4034"]


async def test_source_and_binary_answers_are_merged_and_shared(
    cache: Cache, fixture_client: MakeClient
) -> None:
    listed = {"openssl": ["RLSA-1", "RLSA-2"], "openssl-libs": ["RLSA-2", "RLSA-3"]}
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/querybatch":
            return httpx.Response(404)
        names = [q["package"]["name"] for q in json.loads(request.content)["queries"]]
        asked.extend(names)
        found = [{"vulns": [{"id": i} for i in listed.get(name, [])]} for name in names]
        return httpx.Response(200, json={"results": found})

    sibling = _ROCKY.replace("openssl-libs", "openssl-perl")
    packages = [PackageRef(purl=purl, version="3.0.7-1.el9") for purl in (_ROCKY, sibling)]
    async with fixture_client(handler) as client:
        libs, perl = await OsvAdapter(client, cache).query_packages(packages)
    assert [v.native_id for v in libs.vulns] == ["RLSA-1", "RLSA-2", "RLSA-3"]
    assert [v.native_id for v in perl.vulns] == ["RLSA-1", "RLSA-2"]
    assert asked == ["openssl", "openssl-libs", "openssl-perl"]  # the source only once


async def test_releases_do_not_share_cached_answers(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    def ref(release: int) -> PackageRef:
        purl = f"pkg:deb/debian/policykit-1?upstream=policykit-1&distro=debian-{release}"
        return PackageRef(purl=purl, version="0.105-31")

    async with fixture_client(_distro_handler(load_fixture, ["DEBIAN-CVE-2021-4034"])) as client:
        await OsvAdapter(client, cache).query_packages([ref(12)])
        offline = OsvAdapter(client, cache, offline=True)
        same, other = await offline.query_packages([ref(12), ref(11)])
    assert len(same.vulns) == 1
    assert other.unavailable is not None and other.vulns == []


# --- querybatch pagination and rejection -------------------------------------------


async def test_every_result_page_is_followed(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    bodies: list[list[dict[str, object]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/querybatch":
            return httpx.Response(404)
        queries = json.loads(request.content)["queries"]
        bodies.append(queries)
        if len(bodies) == 1:
            first = {"vulns": [{"id": "GHSA-a"}], "next_page_token": "page2"}
            return httpx.Response(200, json={"results": [first, {"vulns": [{"id": "GHSA-c"}]}]})
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-b"}]}]})

    async with fixture_client(handler) as client:
        results = await OsvAdapter(client, cache).query_packages(PACKAGES[:2])

    assert [[v.native_id for v in r.vulns] for r in results] == [["GHSA-a", "GHSA-b"], ["GHSA-c"]]
    assert len(bodies[1]) == 1  # only the truncated query is asked again
    assert bodies[1][0] == {**bodies[0][0], "page_token": "page2"}


async def test_failure_on_a_later_page_keeps_what_was_listed_and_reports_the_gap(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/querybatch":
            return httpx.Response(404)
        if "page_token" in json.loads(request.content)["queries"][0]:
            return httpx.Response(503)
        first = {"vulns": [{"id": "GHSA-a"}], "next_page_token": "page2"}
        return httpx.Response(200, json={"results": [first]})

    async with fixture_client(handler) as client:
        (result,) = await OsvAdapter(client, cache).query_packages(PACKAGES[:1])

    assert [v.native_id for v in result.vulns] == ["GHSA-a"]
    assert isinstance(result.unavailable, Unavailable)
    assert cache.stats().total_entries == 0  # a partial listing must not be cached


async def test_endless_pagination_is_bounded(
    cache: Cache, fixture_client: MakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("vulnctl.adapters.osv._MAX_PAGES", 3)
    more = {"results": [{"vulns": [], "next_page_token": "again"}]}
    async with fixture_client(lambda request: httpx.Response(200, json=more)) as client:
        (result,) = await OsvAdapter(client, cache).query_packages(PACKAGES[:1])
    assert (
        result.unavailable is not None and result.unavailable.detail == "more than 3 result pages"
    )


async def test_one_malformed_purl_does_not_sink_its_batch(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    # OSV answers HTTP 400 for the entire batch when any query in it is invalid.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/querybatch":
            return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-with-cve.json"))
        queries = json.loads(request.content)["queries"]
        if any(q["package"]["purl"] == "not a purl" for q in queries):
            return httpx.Response(400)
        found = {"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]}
        return httpx.Response(200, json={"results": [found] * len(queries)})

    packages = [PACKAGES[0], PackageRef(purl="not a purl", version="1"), PACKAGES[1]]
    async with fixture_client(handler) as client:
        good, bad, also_good = await OsvAdapter(client, cache).query_packages(packages)
    assert good.unavailable is None and len(good.vulns) == 1
    assert also_good.unavailable is None and len(also_good.vulns) == 1
    assert bad.unavailable is not None and bad.unavailable.detail == "HTTP 400"


async def test_transient_failures_are_retried(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("reset")
        if calls == 2:
            return httpx.Response(503)
        return httpx.Response(200, text=load_fixture("osv", "vuln-ghsa-with-cve.json"))

    async with fixture_client(handler) as client:
        results = await OsvAdapter(client, cache).fetch(["GHSA-35jh-r3h4-6jhm"])
    assert isinstance(results["GHSA-35jh-r3h4-6jhm"].data, VersionData)


def test_merge_versions_keeps_one_record_per_package() -> None:
    ghsa = VersionData(affected=["pkg:pypi/jinja2 <2.11.3"], fixed=["pkg:pypi/jinja2 2.11.3"])
    pysec = VersionData(
        affected=["pkg:pypi/jinja2 >=0.1 <2.11.3"], fixed=["pkg:pypi/jinja2 2.11.3"]
    )
    debian = VersionData(fixed=["pkg:deb/debian/jinja2?distro=debian-11 2.11.3-1"])
    merged = _merge_versions([ghsa, pysec, debian])
    assert merged.affected == ghsa.affected  # not both spellings of the same range
    assert merged.fixed == [*ghsa.fixed, *debian.fixed]
