"""Table formatter tests: rendering, three-key sorting, visible degradation, paths."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from rich.console import Console, RenderableType

from vulnctl.models import (
    CvssData,
    Decision,
    DecisionPath,
    DecisionPathStep,
    Enrichment,
    EpssData,
    ExploitData,
    Finding,
    GhsaData,
    IngestSource,
    KevData,
    PackageRef,
    RankedResult,
    RunMetadata,
    SourceMeta,
    Unavailable,
    UnavailableReason,
    Verdict,
    VersionData,
)
from vulnctl.output import display_fixes, result_sort_key
from vulnctl.output.table import build_paths, build_summary, build_table

_META = SourceMeta(source="test", fetched_at=datetime(2026, 7, 4, tzinfo=UTC), cache_hit=False)
_DOWN = Unavailable(reason=UnavailableReason.SOURCE_DOWN)
_NOT_IMPL = Unavailable(reason=UnavailableReason.NOT_FOUND, detail="no adapter yet")
_STEPS = [
    DecisionPathStep(node="exploitation", value="active", value_source="kev"),
    DecisionPathStep(node="automatable", value="yes", value_source="default"),
]


def _result(
    cve_id: str,
    *,
    decision: Decision,
    epss: EpssData | Unavailable = _DOWN,
    kev: KevData | Unavailable = _DOWN,
    cvss: CvssData | Unavailable = _DOWN,
    degraded: bool = False,
    package: PackageRef | None = None,
    exploits: ExploitData | Unavailable = _NOT_IMPL,
    versions: VersionData | Unavailable = _NOT_IMPL,
    advisory: GhsaData | Unavailable = _NOT_IMPL,
) -> RankedResult:
    return RankedResult(
        finding=Finding(cve_id=cve_id, source=IngestSource.CLI, package=package),
        enrichment=Enrichment(
            epss=epss,
            kev=kev,
            cvss=cvss,
            versions=versions,
            advisory=advisory,
            exploits=exploits,
            provenance={"test": _META},
        ),
        verdict=Verdict(
            decision=decision,
            path=DecisionPath(steps=_STEPS),
            tree_id="toy-v1",
            inputs_degraded=degraded,
        ),
    )


def _epss(score: float) -> EpssData:
    return EpssData(score=score, percentile=score, date=date(2026, 7, 4))


def _cvss(base: float) -> CvssData:
    return CvssData(
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", base_score=base, severity="HIGH"
    )


def _render(renderable: RenderableType) -> str:
    console = Console(width=300, force_terminal=False, legacy_windows=False)
    with console.capture() as capture:
        console.print(renderable)
    return capture.get()


_METADATA = RunMetadata(
    sources=["epss", "kev", "nvd"],
    offline=False,
    cache_hit_rate={"epss": 1.0, "kev": 0.0, "nvd": 0.5},
    degradations=["nvd: CVE-2020-0001 unavailable (source_down)"],
)


def test_sort_is_decision_then_epss_then_cvss() -> None:
    rows = [
        _result("CVE-2020-1111", decision=Decision.TRACK, epss=_epss(0.99)),
        _result("CVE-2020-2222", decision=Decision.ACT, epss=_epss(0.10)),
        _result("CVE-2020-3333", decision=Decision.ATTEND, epss=_epss(0.50)),
        _result("CVE-2020-4444", decision=Decision.ATTEND, epss=_epss(0.70)),
        _result("CVE-2020-5555", decision=Decision.ATTEND, epss=_epss(0.70), cvss=_cvss(9.8)),
        _result("CVE-2020-6666", decision=Decision.TRACK_STAR, epss=_DOWN),
    ]
    text = _render(build_table(rows, _METADATA))
    order = [
        text.index("CVE-2020-2222"),  # act
        text.index("CVE-2020-5555"),  # attend, epss .70, cvss 9.8
        text.index("CVE-2020-4444"),  # attend, epss .70, no cvss
        text.index("CVE-2020-3333"),  # attend, epss .50
        text.index("CVE-2020-6666"),  # track*, epss unavailable
        text.index("CVE-2020-1111"),  # track, even with epss .99
    ]
    assert order == sorted(order)


def test_decision_labels_rendered() -> None:
    rows = [
        _result("CVE-2020-1111", decision=Decision.ACT),
        _result("CVE-2020-2222", decision=Decision.TRACK_STAR),
    ]
    text = _render(build_table(rows, _METADATA))
    assert "ACT" in text
    assert "TRACK*" in text


def test_unavailable_renders_reason_not_blank() -> None:
    text = _render(build_table([_result("CVE-2020-3333", decision=Decision.TRACK)], _METADATA))
    assert text.count("n/a (source down)") >= 2


def test_kev_cell_shows_listed_and_ransomware() -> None:
    listed = _result(
        "CVE-2021-44228",
        decision=Decision.ACT,
        epss=_epss(0.99),
        kev=KevData(listed=True, date_added=date(2021, 12, 10), ransomware=True),
    )
    text = _render(build_table([listed], _METADATA))
    assert "yes ransomware" in text
    assert "2021-12-10" not in text  # date-added detail lives in JSON, not the table
    assert "0.990 (p99.0)" in text


def test_caption_summarizes_run_metadata() -> None:
    row = _result("CVE-2020-1111", decision=Decision.TRACK)
    text = " ".join(_render(build_table([row], _METADATA)).split())
    assert "sources: epss, kev, nvd" in text
    assert "cache hits: 50% avg" in text  # aggregate, not six per-source rates
    assert "degraded: nvd 1 (source down)" in text  # grouped, not one line per finding
    assert "offline" not in text

    offline_meta = _METADATA.model_copy(update={"offline": True})
    assert "offline mode" in " ".join(_render(build_table([row], offline_meta)).split())


def test_degradation_groups_aggregates_pipeline_strings() -> None:
    from vulnctl.output import degradation_groups

    degradations = [
        "nvd: CVE-2020-0001 unavailable (offline)",
        "nvd: CVE-2020-0002 unavailable (offline)",
        "epss: CVE-2020-0001 unavailable (not_found)",
        "osv: GHSA-mh6f-8j2x-4483 has no CVE alias; CVE-only sources cannot answer",
    ]
    groups, other = degradation_groups(degradations)
    assert groups == {("nvd", "offline"): 2, ("epss", "not_found"): 1}
    assert other == ["osv: GHSA-mh6f-8j2x-4483 has no CVE alias; CVE-only sources cannot answer"]


def test_caption_caps_degradation_groups() -> None:
    # A 500-CVE offline run must not become a 3 000-character caption.
    degradations = [
        f"{source}: CVE-2020-0001 unavailable (offline)"
        for source in ("epss", "ghsa", "kev", "nvd", "osv")
    ]
    meta = _METADATA.model_copy(update={"degradations": degradations})
    row = _result("CVE-2020-0001", decision=Decision.TRACK)
    text = " ".join(_render(build_table([row], meta)).split())
    assert "degraded: epss 1 (offline), ghsa 1 (offline), kev 1 (offline), +2 more" in text


def test_package_column_only_on_package_bearing_runs() -> None:
    plain = _render(build_table([_result("CVE-2020-1111", decision=Decision.TRACK)], _METADATA))
    assert "Package" not in plain

    rows = [
        _result(
            "CVE-2021-23337",
            decision=Decision.TRACK,
            package=PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20"),
        ),
        _result("CVE-2020-1111", decision=Decision.TRACK),  # mixed run: cell falls back to —
    ]
    text = _render(build_table(rows, _METADATA))
    assert "Package" in text
    assert "npm/lodash@4.17.20" in text
    assert "pkg:" not in text  # redundant purl scheme prefix is dropped for display
    # The version is not appended twice when the purl already embeds it.
    assert "4.17.20@4.17.20" not in text


def test_exploits_column_renders_counts_and_none() -> None:
    rows = [
        _result(
            "CVE-2021-44228",
            decision=Decision.ACT,
            exploits=ExploitData(edb_ids=["1", "2"], msf_modules=["m"], nuclei_templates=[]),
        ),
        _result("CVE-2020-1111", decision=Decision.TRACK, exploits=ExploitData()),
    ]
    text = _render(build_table(rows, _METADATA))
    assert "EDB·2" in text
    assert "MSF·1" in text
    assert "nuclei" not in text  # zero-count kinds are omitted
    assert "none" in text  # empty ExploitData renders as an explicit 'none'


def test_untrusted_strings_render_literally_not_as_markup() -> None:
    # IDs, purls, and severity labels arrive from scanner files and NVD; a
    # hostile value must not restyle the table (e.g. dim an ACT verdict or
    # hide a cell) — rich markup in them has to survive as literal text.
    hostile = _result(
        "[green]CVE-2020-0001[/green]",
        decision=Decision.ACT,
        cvss=CvssData(vector="CVSS:3.1/AV:N", base_score=9.8, severity="[dim]HIGH[/dim]"),
        package=PackageRef(purl="pkg:npm/[bold red on white]evil[/]"),
        versions=VersionData(fixed=["[blink]1.0[/blink]"]),
        advisory=GhsaData(
            ghsa_id="GHSA-0000-0000-0000",
            severity="high",
            summary="[on red]pwned[/on red]",
            versions=VersionData(),
        ),
    )
    text = _render(build_table([hostile], _METADATA))
    assert "[green]CVE-2020-0001[/green]" in text
    assert "[dim]HIGH[/dim]" in text
    assert "npm/[bold red on white]evil[/]" in text
    assert "[blink]1.0[/blink]" in text
    assert "[on red]pwned[/on red]" in text


def test_fix_column_appears_only_when_a_fix_is_known() -> None:
    plain = _render(build_table([_result("CVE-2020-1111", decision=Decision.TRACK)], _METADATA))
    assert "Fix" not in plain

    rows = [
        _result(
            "CVE-2021-23337",
            decision=Decision.ACT,
            versions=VersionData(affected=["npm <4.17.21"], fixed=["npm 4.17.21"]),
        ),
        _result("CVE-2020-1111", decision=Decision.TRACK),  # mixed run: cell shows n/a
    ]
    text = _render(build_table(rows, _METADATA))
    assert "Fix" in text
    assert "npm 4.17.21" in text
    assert "npm <4.17.21" not in text  # affected ranges stay out of the table


def test_fix_entries_scoped_to_the_findings_package() -> None:
    # OSV lists a fix per affected sibling package; only the finding's own
    # package answers "upgrade to X" — siblings would just be noise.
    row = _result(
        "CVE-2021-23337",
        decision=Decision.TRACK_STAR,
        package=PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20"),
        versions=VersionData(
            fixed=[
                "pkg:npm/lodash 4.17.21",
                "pkg:npm/lodash-es 4.17.21",
                "pkg:gem/lodash-rails 4.17.21",
            ]
        ),
    )
    text = _render(build_table([row], _METADATA))
    assert "4.17.21" in text
    assert "lodash-es" not in text
    assert "lodash-rails" not in text


def test_fix_cell_caps_the_entry_list() -> None:
    fixed = [f"pkg:maven/group/artifact-{i} 2.{i}.0" for i in range(5)]
    row = _result("CVE-2021-44228", decision=Decision.ACT, versions=VersionData(fixed=fixed))
    text = " ".join(_render(build_table([row], _METADATA)).split())
    assert "maven/group/artifact-0 2.0.0" in text  # pkg: scheme dropped
    assert "+2 more" in text
    assert "artifact-4" not in text


def test_summary_column_shows_advisory_description() -> None:
    plain = _render(build_table([_result("CVE-2020-1111", decision=Decision.TRACK)], _METADATA))
    assert "Summary" not in plain

    rows = [
        _result(
            "CVE-2021-23337",
            decision=Decision.ACT,
            advisory=GhsaData(
                ghsa_id="GHSA-35jh-r3h4-6jhm",
                severity="high",
                summary="Command injection in lodash",
                versions=VersionData(),
            ),
        ),
    ]
    text = _render(build_table(rows, _METADATA))
    assert "Summary" in text
    assert "Command injection in lodash" in text


def test_build_summary_rolls_up_verdicts_and_kev() -> None:
    rows = [
        _result("CVE-2020-1111", decision=Decision.ACT, kev=KevData(listed=True)),
        _result("CVE-2020-2222", decision=Decision.ACT),
        _result("CVE-2020-3333", decision=Decision.TRACK),
    ]
    text = _render(build_summary(rows))
    assert "3 finding(s)" in text
    assert "2 ACT" in text
    assert "1 TRACK" in text
    assert "1 KEV-listed" in text
    assert "ATTEND" not in text  # zero-count decisions are omitted
    assert "TRACK*" not in text


def test_paths_render_every_step_with_sources() -> None:
    rows = [
        _result("CVE-2020-2222", decision=Decision.ACT, degraded=True),
        _result("CVE-2020-1111", decision=Decision.TRACK),
    ]
    text = _render(build_paths(rows))
    # Table order: ACT first.
    assert text.index("CVE-2020-2222") < text.index("CVE-2020-1111")
    assert "1. exploitation = active" in text
    assert "[kev]" in text
    assert "2. automatable  = yes" in text  # node names aligned
    assert "[default]" in text
    assert "[degraded: defaults applied]" in text
    assert "(tree toy-v1)" in text


def test_filter_results_threshold_kev_and_limit() -> None:
    from vulnctl.output import filter_results

    rows = [
        _result("CVE-2020-1111", decision=Decision.TRACK),
        _result("CVE-2020-2222", decision=Decision.ACT, kev=KevData(listed=True)),
        _result("CVE-2020-3333", decision=Decision.ATTEND, epss=_epss(0.9)),
        _result("CVE-2020-4444", decision=Decision.ATTEND, epss=_epss(0.5)),
    ]
    thresholded = filter_results(rows, min_decision=Decision.ATTEND)
    assert [r.finding.cve_id for r in thresholded] == [
        "CVE-2020-2222",  # act first: filtering ranks before it cuts
        "CVE-2020-3333",
        "CVE-2020-4444",
    ]
    assert [r.finding.cve_id for r in filter_results(rows, only_kev=True)] == ["CVE-2020-2222"]
    assert [r.finding.cve_id for r in filter_results(rows, limit=2)] == [
        "CVE-2020-2222",
        "CVE-2020-3333",
    ]
    assert filter_results(rows) == sorted(rows, key=result_sort_key)  # no filters: rank only


def test_summary_reports_hidden_rows_but_counts_everything() -> None:
    rows = [
        _result("CVE-2020-1111", decision=Decision.ACT),
        _result("CVE-2020-2222", decision=Decision.TRACK),
    ]
    text = _render(build_summary(rows, shown=1))
    assert "2 finding(s) (showing 1)" in text
    assert "1 ACT" in text  # counts stay unfiltered — a hidden Act is still visible
    assert "1 TRACK" in text

    unfiltered = _render(build_summary(rows, shown=2))
    assert "(showing" not in unfiltered  # no noise when nothing is hidden


def test_table_breaks_into_sections_per_decision() -> None:
    same = [
        _result("CVE-2020-1111", decision=Decision.ATTEND, epss=_epss(0.9)),
        _result("CVE-2020-2222", decision=Decision.ATTEND, epss=_epss(0.5)),
    ]
    assert "├" not in _render(build_table(same, _METADATA))  # one tier: no separator

    mixed = [*same, _result("CVE-2020-3333", decision=Decision.TRACK)]
    assert "├" in _render(build_table(mixed, _METADATA))  # tier change draws a rule


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:deb/debian/libssl1.1@1?upstream=openssl&distro=debian-11.6", ["1.1.1n-0+deb11u6"]),
        ("pkg:deb/debian/openssl@1?distro=debian-12", ["3.0.15-1~deb12u1"]),
        ("pkg:deb/debian/openssl@1?distro=debian-10", []),  # no fix for this release
        ("pkg:deb/debian/openssl@1", ["1.1.1n-0+deb11u6", "3.0.15-1~deb12u1"]),
    ],
)
def test_distro_fixes_are_scoped_to_the_host_release(purl: str, expected: list[str]) -> None:
    fixed = [
        "pkg:deb/debian/openssl?distro=debian-11 1.1.1n-0+deb11u6",
        "pkg:deb/debian/openssl?distro=debian-12 3.0.15-1~deb12u1",
    ]
    row = _result(
        "CVE-2024-9143",
        decision=Decision.TRACK,
        package=PackageRef(purl=purl, version="1"),
        versions=VersionData(fixed=fixed),
    )
    assert display_fixes(row) == expected


def test_encoded_npm_scope_matches_its_own_fix() -> None:
    row = _result(
        "CVE-2023-45133",
        decision=Decision.TRACK,
        package=PackageRef(purl="pkg:npm/@babel/traverse@7.0.0", version="7.0.0"),
        versions=VersionData(fixed=["pkg:npm/%40babel/traverse 7.23.2"]),
    )
    assert display_fixes(row) == ["7.23.2"]


def test_summary_calls_out_unchecked_inputs() -> None:
    assert "0 finding(s) · 4 input(s) NOT checked" in build_summary([], unchecked=4).plain


def test_rocky_fixes_are_scoped_despite_osv_spelling() -> None:
    fixed = [
        "pkg:rpm/rocky-linux/openssl?distro=rocky-linux-8 1:1.1.1k-7.el8_6",
        "pkg:rpm/rocky-linux/openssl?distro=rocky-linux-9 1:3.0.1-41.el9_0",
    ]
    for name in ("openssl", "openssl-libs"):
        upstream = "openssl-3.0.1-1.el9.src.rpm"
        purl = f"pkg:rpm/rocky/{name}@3.0.1-1.el9?distro=rocky-9.0&upstream={upstream}"
        row = _result(
            "CVE-2022-2068",
            decision=Decision.TRACK,
            package=PackageRef(purl=purl, version="3.0.1-1.el9"),
            versions=VersionData(fixed=fixed),
        )
        assert display_fixes(row) == ["1:3.0.1-41.el9_0"]


def test_fixes_filed_by_product_are_all_shown() -> None:
    product = "suse-linux-enterprise-module-for-basesystem-15-sp4"
    row = _result(
        "CVE-2022-43995",
        decision=Decision.TRACK,
        package=PackageRef(purl="pkg:rpm/suse/sudo@1.9?distro=sles-15.5", version="1.9"),
        versions=VersionData(fixed=[f"pkg:rpm/suse/sudo?distro={product} 1.9.9-4.6.1"]),
    )
    assert display_fixes(row) == ["1.9.9-4.6.1"]


def test_stale_kev_shows_in_the_row_and_the_summary() -> None:
    row = _result("CVE-2024-0001", decision=Decision.TRACK, kev=KevData(listed=False, stale=True))
    assert "KEV data stale" in build_summary([row]).plain
    console = Console(width=200)
    with console.capture() as capture:
        console.print(build_table([row], _METADATA))
    assert "no (stale)" in capture.get()
