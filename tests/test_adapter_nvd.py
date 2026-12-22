"""NVD adapter tests, driven entirely by recorded fixtures."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from conftest import LoadFixture, MakeClient
from vulnctl.adapters.nvd import API_KEY_ENV, KeyCheck, NvdAdapter, _select_cvss, check_api_key
from vulnctl.cache import Cache
from vulnctl.models import CvssData, NvdData, Unavailable, UnavailableReason


@pytest.fixture
def cache(tmp_path: Path) -> Cache:
    return Cache(path=tmp_path / "cache.db")


@pytest.fixture(autouse=True)
def no_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(API_KEY_ENV, raising=False)


def _fixture_router(load_fixture: LoadFixture) -> Callable[[httpx.Request], httpx.Response]:
    """Route by cveId param to the matching recorded fixture."""
    by_cve = {
        "CVE-2021-44228": "cve-2021-44228.json",
        "CVE-2023-4863": "multiple-cvss.json",
        "CVE-1999-0095": "v2-only.json",
        "CVE-2023-4128": "rejected.json",
        "CVE-1999-99999": "not-found.json",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        name = by_cve[request.url.params["cveId"]]
        return httpx.Response(200, text=load_fixture("nvd", name))

    return handler


async def test_happy_path_v31_primary_with_cwes(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    data = results["CVE-2021-44228"].data
    assert isinstance(data, NvdData)
    assert isinstance(data.cvss, CvssData)
    # v3.1 Primary (10.0) chosen over the v2 metric (9.3) in the same record.
    assert data.cvss.vector.startswith("CVSS:3.1/")
    assert data.cvss.base_score == 10.0
    assert data.cvss.severity == "CRITICAL"
    assert data.cwes == ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]


async def test_multiple_v31_entries_resolve_to_primary(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2023-4863"])

    data = results["CVE-2023-4863"].data
    assert isinstance(data, NvdData)
    assert isinstance(data.cvss, CvssData)
    assert data.cvss.base_score == 8.8
    assert data.cvss.severity == "HIGH"
    assert data.cwes == ["CWE-787"]


async def test_v2_only_cve_records_available_data(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-1999-0095"])

    data = results["CVE-1999-0095"].data
    assert isinstance(data, NvdData)
    assert isinstance(data.cvss, CvssData)
    # v2 vector: no CVSS:3.1/ prefix, severity from the metric level.
    assert not data.cvss.vector.startswith("CVSS:")
    assert data.cvss.base_score == 10.0
    assert data.cvss.severity == "HIGH"
    assert data.cwes == []  # NVD-CWE-Other placeholder is filtered out


async def test_rejected_cve_is_not_found(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2023-4128"])

    data = results["CVE-2023-4128"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.NOT_FOUND
    assert data.detail is not None and "rejected" in data.detail


async def test_unknown_cve_is_not_found(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-1999-99999"])

    data = results["CVE-1999-99999"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.NOT_FOUND


async def test_503_retries_then_succeeds(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    body = load_fixture("nvd", "cve-2021-44228.json")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503) if calls == 1 else httpx.Response(200, text=body)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    assert calls == 2
    assert isinstance(results["CVE-2021-44228"].data, NvdData)


async def test_persistent_503_gives_up_as_source_down(
    cache: Cache, fixture_client: MakeClient
) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    assert calls == NvdAdapter._MAX_ATTEMPTS
    data = results["CVE-2021-44228"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN


async def test_persistent_403_gives_up_as_rate_limited(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(403)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    data = results["CVE-2021-44228"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.RATE_LIMITED


async def test_api_key_header_and_keyed_rate_limit(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(API_KEY_ENV, "test-key-not-real")
    seen_headers: list[str | None] = []
    body = load_fixture("nvd", "cve-2021-44228.json")

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("apiKey"))
        return httpx.Response(200, text=body)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        assert adapter.rate_limit.requests == 40
        await adapter.fetch(["CVE-2021-44228"])

    assert seen_headers == ["test-key-not-real"]


async def test_unkeyed_rate_limit_and_no_header(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    seen_headers: list[str | None] = []
    body = load_fixture("nvd", "cve-2021-44228.json")

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("apiKey"))
        return httpx.Response(200, text=body)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        assert adapter.rate_limit.requests == 4
        await adapter.fetch(["CVE-2021-44228"])

    assert seen_headers == [None]


async def test_cache_hit_skips_network(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    calls = 0
    body = load_fixture("nvd", "cve-2021-44228.json")

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text=body)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        first = await adapter.fetch(["CVE-2021-44228"])
        second = await adapter.fetch(["CVE-2021-44228"])

    assert calls == 1
    assert second["CVE-2021-44228"].meta.cache_hit is True
    assert second["CVE-2021-44228"].data == first["CVE-2021-44228"].data


async def test_corrupt_cache_row_is_refetched_not_fatal(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    cache.set("nvd", "CVE-2021-44228", '{"schema": "from-an-old-version"}')
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    assert isinstance(results["CVE-2021-44228"].data, NvdData)
    assert results["CVE-2021-44228"].meta.cache_hit is False  # treated as a miss


async def test_oversized_response_degrades_to_source_down(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnctl.adapters import base

    monkeypatch.setattr(base, "MAX_RESPONSE_BYTES", 16)
    async with fixture_client(_fixture_router(load_fixture)) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["CVE-2021-44228"])

    data = results["CVE-2021-44228"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN
    assert data.detail == "response exceeds size limit"


async def test_offline_answers_from_cache_only(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    # Warm the cache online first.
    async with fixture_client(_fixture_router(load_fixture)) as client:
        await NvdAdapter(client, cache).fetch(["CVE-2021-44228"])

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must never touch the network")

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache, offline=True)
        results = await adapter.fetch(["CVE-2021-44228", "CVE-2023-4863"])

    assert isinstance(results["CVE-2021-44228"].data, NvdData)  # from cache
    cold = results["CVE-2023-4863"].data
    assert isinstance(cold, Unavailable)
    assert cold.reason is UnavailableReason.OFFLINE


async def test_non_cve_ids_never_reach_the_network(
    cache: Cache, fixture_client: MakeClient
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("non-CVE IDs must not produce a request")

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        results = await adapter.fetch(["GHSA-mh6f-8j2x-4483"])

    data = results["GHSA-mh6f-8j2x-4483"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.NOT_FOUND
    assert data.detail == "NVD indexes CVE IDs only"


async def test_progress_advances_sum_to_requested_ids(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=load_fixture("nvd", "cve-2021-44228.json"))

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache)
        adapter.progress = calls.append
        await adapter.fetch(["CVE-2021-44228", "GHSA-mh6f-8j2x-4483"])
    assert sum(calls) == 2  # one fetched, one guard-answered


# --- credential hand-off and the invalid-key answer ---------------------------

_INVALID_KEY = httpx.Response(404, headers={"message": "Invalid apiKey."})


async def test_credential_is_sent_and_wins_over_the_env_var(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(API_KEY_ENV, "env-key-not-real")
    seen_headers: list[str | None] = []
    body = load_fixture("nvd", "cve-2021-44228.json")

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("apiKey"))
        return httpx.Response(200, text=body)

    async with fixture_client(handler) as client:
        adapter = NvdAdapter(client, cache, credential="saved-key-not-real")
        assert adapter.rate_limit.requests == 40
        await adapter.fetch(["CVE-2021-44228"])

    assert seen_headers == ["saved-key-not-real"]


async def test_rejected_key_is_named_not_reported_as_a_bare_404(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: _INVALID_KEY) as client:
        results = await NvdAdapter(client, cache, credential="bad").fetch(["CVE-2021-44228"])

    data = results["CVE-2021-44228"].data
    assert isinstance(data, Unavailable)
    assert data.reason is UnavailableReason.SOURCE_DOWN
    assert data.detail == "NVD rejected the API key (Invalid apiKey)"


async def test_plain_404_is_still_reported_by_status(
    cache: Cache, fixture_client: MakeClient
) -> None:
    async with fixture_client(lambda request: httpx.Response(404)) as client:
        results = await NvdAdapter(client, cache).fetch(["CVE-2021-44228"])

    data = results["CVE-2021-44228"].data
    assert isinstance(data, Unavailable) and data.detail == "HTTP 404"


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(200, text="{}"), KeyCheck.VALID),
        (_INVALID_KEY, KeyCheck.INVALID),
        (httpx.Response(503), KeyCheck.UNVERIFIED),
    ],
    ids=["valid", "invalid", "nvd-down"],
)
async def test_check_api_key(
    fixture_client: MakeClient, response: httpx.Response, expected: KeyCheck
) -> None:
    seen: list[tuple[str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.headers.get("apiKey"), request.url.params.get("cveId")))
        return response

    async with fixture_client(handler) as client:
        outcome, detail = await check_api_key(client, "candidate-key")

    assert outcome is expected and detail
    assert seen == [("candidate-key", "CVE-2021-44228")]  # exactly one probe


async def test_check_api_key_network_error_is_unverified(fixture_client: MakeClient) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    async with fixture_client(handler) as client:
        outcome, detail = await check_api_key(client, "candidate-key")

    assert outcome is KeyCheck.UNVERIFIED
    assert "could not reach NVD" in detail


async def test_v4_only_cve_yields_its_v4_score(
    cache: Cache, load_fixture: LoadFixture, fixture_client: MakeClient
) -> None:
    body = load_fixture("nvd", "v4-only.json")
    async with fixture_client(lambda request: httpx.Response(200, text=body)) as client:
        results = await NvdAdapter(client, cache).fetch(["CVE-2026-19677"])

    data = results["CVE-2026-19677"].data
    assert isinstance(data, NvdData)
    assert isinstance(data.cvss, CvssData)
    assert data.cvss.vector.startswith("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/")
    assert data.cvss.severity


def test_v3_is_preferred_over_v4_and_v4_over_v2(load_fixture: LoadFixture) -> None:
    v4 = json.loads(load_fixture("nvd", "v4-only.json"))["vulnerabilities"][0]["cve"]["metrics"]
    log4shell = json.loads(load_fixture("nvd", "cve-2021-44228.json"))
    older = log4shell["vulnerabilities"][0]["cve"]["metrics"]
    with_v3 = _select_cvss({**older, **v4})
    assert isinstance(with_v3, CvssData) and with_v3.vector.startswith("CVSS:3.1/")
    with_v2 = _select_cvss({"cvssMetricV2": older["cvssMetricV2"], **v4})
    assert isinstance(with_v2, CvssData) and with_v2.vector.startswith("CVSS:4.0/")


@pytest.mark.parametrize(
    ("age_hours", "offline", "requests"), [(23, False, 0), (25, False, 1), (25, True, 0)]
)
async def test_unscored_record_is_reasked_after_a_day_not_a_week(
    cache: Cache,
    load_fixture: LoadFixture,
    fixture_client: MakeClient,
    age_hours: int,
    offline: bool,
    requests: int,
) -> None:
    payload = json.loads(load_fixture("nvd", "v4-only.json"))
    payload["vulnerabilities"][0]["cve"]["metrics"] = {}
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json=payload)

    async with fixture_client(handler) as client:
        await NvdAdapter(client, cache).fetch(["CVE-2026-19677"])
        cached_at = datetime.now(UTC) - timedelta(hours=age_hours)
        with sqlite3.connect(cache.path) as conn:
            conn.execute("UPDATE cache SET fetched_at = ?", (cached_at.isoformat(),))
        calls = 0
        await NvdAdapter(client, cache, offline=offline).fetch(["CVE-2026-19677"])
    assert calls == requests
