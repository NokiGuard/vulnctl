"""CISA KEV adapter: known-exploited membership per CVE.

The feed is one JSON document covering the whole catalog, so a single fetch
serves every CVE in the run. The catalog is reduced to a validated
``{cve_id: entry}`` mapping before caching (key ``catalog``, TTL 6h).

Absence from the catalog is a *real answer* — ``KevData(listed=False)`` —
never ``Unavailable``.

Fallback: when the feed is unreachable (after retries) or the run is offline,
the newest local copy answers — the cached catalog at any age, or the bundled
``vulnctl/data/kev_snapshot.json.gz`` (a verbatim gzipped capture of the feed,
dated by its ``dateReleased`` field). An older catalog can miss recent
additions but still flags everything it lists, so it beats no KEV data at all.
Online, the substitution is recorded in ``notes`` and every answer is marked
``stale``, so ``--fail-on`` does not take "not listed" from an old copy as
proof. ``--offline`` is a request for local data, so its answers are not marked.
Only when no copy is usable does the field degrade to ``Unavailable``.

A feed without a single usable entry is treated as a broken feed, not as an
empty catalog: it would turn every CVE into "not listed".
"""

from __future__ import annotations

import gzip
import json
from datetime import UTC, date, datetime, timedelta
from importlib import resources
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from vulnctl.adapters.base import (
    OFFLINE_TTL,
    SourceAdapter,
    SourceResult,
    body_too_large,
    register,
)
from vulnctl.models import KevData, SourceMeta, Unavailable, UnavailableReason, is_cve_id

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CATALOG_KEY = "catalog"


class _KevEntry(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

    date_added: date | None = None
    ransomware: bool = False


class _KevCatalog(BaseModel):
    """Reduced, validated form of the feed — what we cache and read back."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

    date_released: datetime | None = None
    entries: dict[str, _KevEntry]


def _reduce_feed(feed: Any) -> _KevCatalog | None:
    """Boil the raw feed down to the catalog mapping; None if unrecognizable."""
    if not isinstance(feed, dict) or not isinstance(feed.get("vulnerabilities"), list):
        return None
    entries: dict[str, _KevEntry] = {}
    for vuln in feed["vulnerabilities"]:
        if not isinstance(vuln, dict) or "cveID" not in vuln:
            continue  # malformed entry: skip it, keep the rest of the catalog
        try:
            date_added = date.fromisoformat(str(vuln.get("dateAdded")))
        except ValueError:
            date_added = None
        entries[str(vuln["cveID"]).upper()] = _KevEntry(
            date_added=date_added,
            ransomware=vuln.get("knownRansomwareCampaignUse") == "Known",
        )
    try:
        released = datetime.fromisoformat(str(feed.get("dateReleased")))
        if released.tzinfo is None:
            released = released.replace(tzinfo=UTC)
    except ValueError:
        released = None
    if not entries:
        return None
    return _KevCatalog(date_released=released, entries=entries)


def _load_snapshot() -> _KevCatalog | None:
    path = resources.files("vulnctl.data").joinpath("kev_snapshot.json.gz")
    with path.open("rb") as f:
        return _reduce_feed(json.loads(gzip.decompress(f.read())))


@register
class KevAdapter(SourceAdapter):
    """One catalog fetch per run; every CVE is answered from the mapping."""

    name = "kev"
    ttl = timedelta(hours=6)
    supports_offline = True

    async def fetch(self, cve_ids: list[str]) -> dict[str, SourceResult]:
        # The catalog holds CVE IDs only: answering listed=False for a GHSA ID
        # would assert a fact it cannot contain. Guarded before the catalog
        # branch so non-CVE IDs are not_found even when the catalog is down,
        # and a run with no CVE IDs never fetches it at all.
        results: dict[str, SourceResult] = {}
        lookups: list[str] = []
        for cve_id in cve_ids:
            if is_cve_id(cve_id):
                lookups.append(cve_id)
            else:
                results[cve_id] = SourceResult(
                    data=Unavailable(
                        reason=UnavailableReason.NOT_FOUND, detail="KEV catalogs CVE IDs only"
                    ),
                    meta=self._meta(datetime.now(UTC), cache_hit=False),
                )
        if not lookups:
            self.progress(len(cve_ids))
            return results

        catalog, meta, stale = await self._get_catalog()
        if catalog is None:
            reason = UnavailableReason.OFFLINE if self._offline else UnavailableReason.SOURCE_DOWN
            failure = SourceResult(
                data=Unavailable(reason=reason, detail="KEV catalog unavailable"), meta=meta
            )
            results.update(dict.fromkeys(lookups, failure))
            self.progress(len(cve_ids))
            return results

        for cve_id in lookups:
            entry = catalog.entries.get(cve_id)
            if entry is None:
                data = KevData(listed=False, stale=stale)
            else:
                data = KevData(
                    listed=True,
                    date_added=entry.date_added,
                    ransomware=entry.ransomware,
                    stale=stale,
                )
            results[cve_id] = SourceResult(data=data, meta=meta)
        self.progress(len(cve_ids))  # one catalog answers every ID at once
        return results

    async def _get_catalog(self) -> tuple[_KevCatalog | None, SourceMeta, bool]:
        """``(catalog, provenance, stale)``; stale = stands in for a failed fetch."""
        if self._offline:
            return *self._local_catalog(), False
        cached = self._cached_catalog(self.ttl)
        if cached is not None:
            return *cached, False

        try:
            response = await self._send_with_retry(
                lambda: self._client.get(FEED_URL, follow_redirects=True)
            )
            response.raise_for_status()
            catalog = None if body_too_large(response) else _reduce_feed(response.json())
        except (httpx.HTTPError, ValueError):
            catalog = None
        if catalog is not None:
            self._cache.set(self.name, _CATALOG_KEY, catalog.model_dump_json())
            return catalog, self._meta(datetime.now(UTC), cache_hit=False), False

        catalog, meta = self._local_catalog()
        if catalog is not None:
            origin = "cached" if meta.cache_hit else "bundled"
            self.notes.append(
                f"kev: feed unreachable; used the {origin} catalog from {meta.fetched_at.date()}"
            )
        return catalog, meta, True

    def _cached_catalog(self, ttl: timedelta) -> tuple[_KevCatalog, SourceMeta] | None:
        cached = self._cache.get_entry(self.name, _CATALOG_KEY, ttl)
        if cached is None:
            return None
        try:
            catalog = _KevCatalog.model_validate_json(cached.payload)
        except ValidationError:
            return None  # cache written by an incompatible version
        if not catalog.entries:
            return None  # an older version cached a broken feed
        return catalog, self._meta(cached.fetched_at, cache_hit=True)

    def _local_catalog(self) -> tuple[_KevCatalog | None, SourceMeta]:
        """The newest catalog available without the network, at any age."""
        cached = self._cached_catalog(OFFLINE_TTL)
        snapshot = _load_snapshot()
        released = snapshot.date_released if snapshot is not None else None
        if cached is not None and (released is None or cached[1].fetched_at >= released):
            return cached
        return snapshot, self._meta(released or datetime.now(UTC), cache_hit=False)

    def _meta(self, fetched_at: datetime, *, cache_hit: bool) -> SourceMeta:
        return SourceMeta(source=self.name, fetched_at=fetched_at, cache_hit=cache_hit)
