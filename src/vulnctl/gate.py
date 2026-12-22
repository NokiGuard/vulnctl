"""CI-gate evaluation for ``--fail-on`` (SPEC.md FR-17).

A gate that passes because a source was down is worse than one that fails:
nobody looks at a green check. So the gate has three outcomes. It *trips* when
a verdict meets the threshold, *passes* when none does, and is *inconclusive*
when none does but data that could not be fetched might have changed that.

Inconclusive is decided by substitution, not by the mere presence of a
degradation: each failed input is replaced by every answer it could have
given, and the tree is re-walked. A missing input that cannot reach the
threshold — an advisory summary, or CVSS on a finding nothing exploits — never
blocks a build. ``not_found`` is a real answer from a source that responded,
so it does not count as a failure. "Not in KEV" from an outdated copy of the
catalog does: the CVE may have been added since.

Everything here is pure: no I/O, and the engine does all tree walking.
"""

from __future__ import annotations

from itertools import product

from vulnctl.context import OrgContext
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
from vulnctl.ssvc.engine import evaluate
from vulnctl.ssvc.tree import DecisionTree

EXIT_OK = 0
EXIT_TRIPPED = 2
EXIT_INCONCLUSIVE = 3

_FAILED = frozenset(
    {UnavailableReason.SOURCE_DOWN, UnavailableReason.OFFLINE, UnavailableReason.RATE_LIMITED}
)

# One stand-in per distinguishable answer the ``ssvc.tree`` resolvers can see.
_ANY_KEV = (KevData(listed=True), KevData(listed=False))
_ANY_EXPLOITS = (ExploitData(edb_ids=["hypothetical"]), ExploitData())
_ANY_CVSS = tuple(
    CvssData(vector=f"CVSS:3.1/AV:{av}/AC:L/PR:N/UI:N", base_score=0.0, severity="NONE")
    for av in ("N", "P")
)

_NO_ANSWER = Unavailable(reason=UnavailableReason.SOURCE_DOWN)
_UNKNOWN = Enrichment(
    epss=_NO_ANSWER,
    kev=_NO_ANSWER,
    cvss=_NO_ANSWER,
    versions=_NO_ANSWER,
    advisory=_NO_ANSWER,
    exploits=_NO_ANSWER,
)


def _failed(value: object) -> bool:
    return isinstance(value, Unavailable) and value.reason in _FAILED


def _kev_unknown(kev: KevData | Unavailable) -> bool:
    return _failed(kev) or (isinstance(kev, KevData) and kev.stale and not kev.listed)


def could_reach(
    enrichment: Enrichment, context: OrgContext, tree: DecisionTree, threshold: Decision
) -> bool:
    """Could the inputs that failed to load have put this finding at ``threshold``?"""
    candidates = product(
        _ANY_KEV if _kev_unknown(enrichment.kev) else (enrichment.kev,),
        _ANY_EXPLOITS if _failed(enrichment.exploits) else (enrichment.exploits,),
        _ANY_CVSS if _failed(enrichment.cvss) else (enrichment.cvss,),
    )
    return any(
        evaluate(
            enrichment.model_copy(update={"kev": kev, "exploits": exploits, "cvss": cvss}),
            context,
            tree,
        ).decision.rank
        >= threshold.rank
        for kev, exploits, cvss in candidates
    )


def gate_exit_code(
    results: list[RankedResult],
    metadata: RunMetadata,
    context: OrgContext,
    tree: DecisionTree,
    threshold: Decision | None,
    *,
    allow_incomplete: bool = False,
) -> tuple[int, str | None]:
    """The ``--fail-on`` exit code, plus the reason when the gate is inconclusive.

    Always give this the *unfiltered* results: display filters must not be
    able to hide a verdict from the gate. ``None`` disables the gate.
    """
    if threshold is None:
        return EXIT_OK, None
    if any(result.verdict.decision.rank >= threshold.rank for result in results):
        return EXIT_TRIPPED, None

    reasons: list[str] = []
    if metadata.unchecked and could_reach(_UNKNOWN, context, tree, threshold):
        reasons.append(f"{len(metadata.unchecked)} input(s) could not be checked")
    uncertain = sum(could_reach(r.enrichment, context, tree, threshold) for r in results)
    if uncertain:
        reasons.append(
            f"{uncertain} finding(s) could reach {threshold.value}: data is missing or stale"
        )
    if not reasons:
        return EXIT_OK, None
    return EXIT_OK if allow_incomplete else EXIT_INCONCLUSIVE, "; ".join(reasons)
