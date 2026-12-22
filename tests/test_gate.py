"""``--fail-on`` gate: trips, passes, or admits it can't tell."""

from __future__ import annotations

import pytest

from test_output_table import _result
from vulnctl.context import Exposure, MissionImpact, OrgContext
from vulnctl.gate import could_reach, gate_exit_code
from vulnctl.models import (
    CvssData,
    Decision,
    Enrichment,
    ExploitData,
    KevData,
    RankedResult,
    RunMetadata,
    Unavailable,
    UnavailableReason,
)
from vulnctl.pipeline import apply_tree
from vulnctl.ssvc.tree import load_bundled_tree

TREE = load_bundled_tree()
DOWN = Unavailable(reason=UnavailableReason.SOURCE_DOWN)
NOT_FOUND = Unavailable(reason=UnavailableReason.NOT_FOUND)
NETWORK = CvssData(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N", base_score=9.8, severity="CRITICAL")
LOCAL = CvssData(vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N", base_score=7.8, severity="HIGH")


def _enrichment(
    *,
    kev: KevData | Unavailable = KevData(listed=False),  # noqa: B008  (frozen)
    exploits: ExploitData | Unavailable = ExploitData(),  # noqa: B008
    cvss: CvssData | Unavailable = NETWORK,
) -> Enrichment:
    return Enrichment(
        epss=DOWN, kev=kev, cvss=cvss, versions=DOWN, advisory=DOWN, exploits=exploits
    )


def _metadata(*unchecked: str) -> RunMetadata:
    return RunMetadata(sources=[], offline=False, cache_hit_rate={}, unchecked=list(unchecked))


def _ranked(enrichment: Enrichment, context: OrgContext) -> list[RankedResult]:
    finding = _result("CVE-2024-0001", decision=Decision.TRACK)
    return apply_tree([finding.model_copy(update={"enrichment": enrichment})], context, TREE)


@pytest.mark.parametrize(
    ("decisions", "threshold", "expected"),
    [
        ([Decision.ACT], Decision.ACT, 2),
        ([Decision.ATTEND], Decision.ACT, 0),  # below threshold
        ([Decision.ATTEND], Decision.ATTEND, 2),
        ([Decision.TRACK, Decision.ATTEND], Decision.ATTEND, 2),  # any one meeting it trips
        ([Decision.TRACK, Decision.TRACK_STAR], Decision.ATTEND, 0),
        ([Decision.TRACK], Decision.TRACK, 2),  # track threshold trips on anything
        ([Decision.ACT], None, 0),  # no gate
        ([], Decision.ACT, 0),  # no findings
    ],
)
def test_complete_data_trips_or_passes(
    decisions: list[Decision], threshold: Decision | None, expected: int
) -> None:
    rows = [
        _result(f"CVE-2020-{i:04d}", decision=d).model_copy(update={"enrichment": _enrichment()})
        for i, d in enumerate(decisions)
    ]
    assert gate_exit_code(rows, _metadata(), OrgContext(), TREE, threshold) == (expected, None)


def test_unchecked_packages_make_an_empty_run_inconclusive() -> None:
    code, reason = gate_exit_code([], _metadata("pkg:npm/a"), OrgContext(), TREE, Decision.ACT)
    assert code == 3
    assert reason == "1 input(s) could not be checked"


def test_unchecked_packages_do_not_matter_when_the_threshold_is_unreachable() -> None:
    # Nothing on an isolated, low-impact estate can ever be Act.
    context = OrgContext(exposure=Exposure.ISOLATED, mission_impact=MissionImpact.LOW)
    assert gate_exit_code([], _metadata("pkg:npm/a"), context, TREE, Decision.ACT) == (0, None)


def test_kev_outage_is_inconclusive_even_with_a_known_exploit() -> None:
    # poc is what the exploit index proves; KEV, had it answered, might say active.
    ranked = _ranked(_enrichment(kev=DOWN, exploits=ExploitData(edb_ids=["1"])), OrgContext())
    assert ranked[0].verdict.decision is Decision.ATTEND
    code, reason = gate_exit_code(ranked, _metadata(), OrgContext(), TREE, Decision.ACT)
    assert code == 3
    assert reason == "1 finding(s) could reach act: data is missing or stale"


def test_allow_incomplete_passes_but_still_says_why() -> None:
    code, reason = gate_exit_code(
        [], _metadata("pkg:npm/a"), OrgContext(), TREE, Decision.ACT, allow_incomplete=True
    )
    assert code == 0
    assert reason is not None


def test_a_tripped_gate_beats_an_inconclusive_one() -> None:
    ranked = _ranked(_enrichment(kev=KevData(listed=True)), OrgContext())
    metadata = _metadata("pkg:npm/a")
    assert gate_exit_code(ranked, metadata, OrgContext(), TREE, Decision.ACT) == (2, None)


@pytest.mark.parametrize(
    ("enrichment", "expected"),
    [
        (_enrichment(cvss=DOWN), False),  # unexploited: CVSS can't lift it to Act
        (_enrichment(kev=NOT_FOUND, exploits=NOT_FOUND), False),  # sources answered
        (_enrichment(kev=DOWN), True),
        (_enrichment(kev=KevData(listed=False, stale=True)), True),  # maybe added since
        (_enrichment(kev=KevData(listed=False, stale=True), cvss=LOCAL), False),
        (_enrichment(kev=DOWN, cvss=LOCAL), False),  # active but not automatable: Attend
        (_enrichment(kev=DOWN, cvss=DOWN), True),
        (_enrichment(exploits=DOWN), False),  # poc tops out at Attend here
    ],
)
def test_could_reach_act_only_through_failed_inputs(enrichment: Enrichment, expected: bool) -> None:
    assert could_reach(enrichment, OrgContext(), TREE, Decision.ACT) is expected
