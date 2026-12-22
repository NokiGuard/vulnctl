"""CLI smoke tests via Typer's test runner."""

from __future__ import annotations

import json
import re
from importlib.metadata import version as pkg_version
from pathlib import Path

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from vulnctl.cache import Cache
from vulnctl.cli import app
from vulnctl.cli_help import _EXAMPLES

runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated_cache_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate the cache under tmp_path and widen the terminal so cells don't wrap."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setenv("COLUMNS", "200")
    # The progress display gates on stderr.isatty(), not rich's FORCE_COLOR
    # detection — but scrub the env anyway so a dev shell can't flip anything.
    monkeypatch.delenv("FORCE_COLOR", raising=False)


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"vulnctl {pkg_version('vulnctl')}" in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output


def _subcommand_flags() -> set[str]:
    """Every option flag registered under a subcommand, walked independently.

    Deliberately does not reuse ``cli_help``'s own walk — the point is to catch
    a flag the generated root summary would miss. The root's own options are
    excluded: they render in Typer's help panel, which forces colour under
    GITHUB_ACTIONS (see ``test_completion_options_present``).
    """
    flags: set[str] = set()
    stack = list(get_command(app).commands.values())
    while stack:
        cmd = stack.pop()
        stack.extend(getattr(cmd, "commands", {}).values())
        flags.update(
            opt
            for param in cmd.params
            if param.param_type_name == "option"  # arguments carry a name, not a flag
            for opt in param.opts
        )
    return flags


def test_root_help_lists_every_subcommand_flag() -> None:
    # `vulnctl --help` on its own has to be usable: Typer's root help names the
    # commands but none of their flags, so cli_help appends a generated summary.
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert sorted(flag for flag in _subcommand_flags() if flag not in result.output) == []


def test_root_help_shows_usage_shapes_and_examples() -> None:
    result = runner.invoke(app, ["--help"])
    assert "vulnctl enrich [OPTIONS] [VULN_ID...]" in result.output
    assert "vulnctl explain [OPTIONS] VULN_ID" in result.output
    assert "vulnctl cache purge [OPTIONS]" in result.output
    assert "vulnctl enrich CVE-2021-44228 CVE-2019-0708 --offline --show-path" in result.output
    assert "vulnctl COMMAND --help" in result.output  # pointer to per-command detail


def test_root_help_type_column_matches_per_command_help() -> None:
    # The type column is Click's own metavar, not a hand-derived one, so it
    # tracks whatever spelling the installed Typer uses (0.26 prints `PATH`,
    # 0.27 prints `<path>`) instead of disagreeing with the panels above it.
    def plain(text: str) -> str:
        return re.sub(r"\x1b\[[0-9;]*m", "", text)  # CI forces colour on Typer's console

    def option_row(output: str) -> str:
        # The flag also occurs inside other params' help text; take the row it
        # heads, panel border and indent stripped.
        rows = [ln.lstrip("│ ") for ln in plain(output).splitlines()]
        (row,) = [ln for ln in rows if ln.startswith("--sbom")]
        return row

    metavar = option_row(runner.invoke(app, ["enrich", "--help"]).output).split()[1]
    assert metavar.strip("<>").lower() == "path"
    assert metavar in option_row(runner.invoke(app, ["--help"]).output)


def test_help_examples_use_real_flags() -> None:
    """Worked examples rot silently; assert every flag in them still exists."""
    known = _subcommand_flags()
    for _comment, command in _EXAMPLES:
        tail = command.split("vulnctl", 1)[1]  # skip flags belonging to piped-in tools
        used = {token for token in tail.split() if token.startswith("-") and token != "-"}
        assert used <= known, f"unknown flag(s) in example: {sorted(used - known)}"


def test_enrich_offline_renders_table_from_snapshots() -> None:
    """End-to-end offline run: bundled snapshots only, zero network."""
    result = runner.invoke(app, ["enrich", "--offline", "cve-2021-44228", "CVE-2019-0708"])
    assert result.exit_code == 0
    # IDs normalized to uppercase; both CVEs are in the bundled snapshots.
    assert "CVE-2021-44228" in result.output
    assert "CVE-2019-0708" in result.output
    assert "ransomware" in result.output  # both are KEV ransomware entries
    assert "n/a (offline)" in result.output  # NVD has no snapshot -> visibly degraded
    assert "offline mode" in result.output
    assert "ACT" in result.output  # KEV-listed + defaults on internet/high context
    assert "2 finding(s)" in result.output  # verdict rollup line closes the run


def test_enrich_offline_with_context_and_show_path() -> None:
    """DoD flow: verdict with complete decision path, defaults visibly sourced."""
    result = runner.invoke(
        app,
        [
            "enrich",
            "--offline",
            "--context",
            str(Path(__file__).parent.parent / "examples" / "context.yaml"),
            "--show-path",
            "CVE-2021-44228",
        ],
    )
    assert result.exit_code == 0
    # KEV snapshot marks it active; NVD is offline so automatable falls to
    # the tree default and must be visible as such in the path.
    assert "exploitation = active" in result.output
    assert "[kev]" in result.output
    assert "automatable" in result.output
    assert "[default]" in result.output
    assert "[context]" in result.output
    assert "degraded: defaults applied" in result.output
    assert "cisa-deployer-v1" in result.output


def test_enrich_bad_context_file_fails_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "context.yaml"
    bad.write_text("exposrue: internet\n")
    result = runner.invoke(app, ["enrich", "--offline", "--context", str(bad), "CVE-2021-44228"])
    assert result.exit_code == 1
    assert "error" in result.output


def test_enrich_bad_tree_file_fails_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "tree.yaml"
    bad.write_text("id: broken\n")
    result = runner.invoke(app, ["enrich", "--offline", "--tree", str(bad), "CVE-2021-44228"])
    assert result.exit_code == 1
    assert "error" in result.output


def test_enrich_invalid_id_rejected() -> None:
    # GHSA IDs are valid input; an ID outside both schemes is the hard error.
    result = runner.invoke(app, ["enrich", "CVE-2021-44228", "GHSA-0000-0000-0000"])
    assert result.exit_code == 1  # input error, not a usage (2) or gate (2) code
    assert "GHSA-0000-0000-0000" in result.output


NPM_SBOM = Path(__file__).parent / "fixtures" / "sbom" / "npm-app.cdx.json"
NPM_SCAN = Path(__file__).parent / "fixtures" / "grype" / "npm-app.json"


def test_enrich_requires_exactly_one_input_mode() -> None:
    for args in (
        ["enrich", "CVE-2021-44228", "--sbom", str(NPM_SBOM)],
        ["enrich", "--sbom", str(NPM_SBOM), "--grype", str(NPM_SCAN)],
        ["enrich"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 1
        assert "exactly one input" in result.output


def test_enrich_sbom_offline_cold_cache_degrades_but_succeeds() -> None:
    """Offline with an empty cache: discovery degrades to warnings, run still exits 0."""
    result = runner.invoke(app, ["enrich", "--offline", "--sbom", str(NPM_SBOM)])
    assert result.exit_code == 0
    assert "vulnctl enrichment" in result.output
    assert "degraded" in result.output  # skipped component + offline discovery


def test_enrich_sbom_malformed_fails_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "app.cdx.json"
    bad.write_text('{"bomFormat": "SPDX"}')
    result = runner.invoke(app, ["enrich", "--sbom", str(bad)])
    assert result.exit_code == 1
    assert "not a CycloneDX SBOM" in result.output


def test_enrich_grype_offline_renders_findings() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "--grype", str(NPM_SCAN)])
    assert result.exit_code == 0
    assert "CVE-2021-23337" in result.output
    assert "npm/lodash@4.17.20" in result.output  # Package column on scanner runs


def test_enrich_offline_ghsa_positional() -> None:
    # Cold cache offline: no alias resolution possible — the GHSA ID survives
    # (case-normalized) and the run is visibly degraded, not an error.
    result = runner.invoke(app, ["enrich", "--offline", "ghsa-MH6F-8J2X-4483"])
    assert result.exit_code == 0
    assert "GHSA-mh6f-8j2x-4483" in result.output
    assert "degraded" in result.output


def test_enrich_grype_ghsa_only_offline() -> None:
    scan = Path(__file__).parent / "fixtures" / "grype" / "ghsa-only.json"
    result = runner.invoke(app, ["enrich", "--offline", "--grype", str(scan)])
    assert result.exit_code == 0
    assert "GHSA-35jh-r3h4-6jhm" in result.output
    assert "GHSA-mh6f-8j2x-4483" in result.output


def test_enrich_grype_reads_stdin_via_dash() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "--grype", "-"], input=NPM_SCAN.read_text())
    assert result.exit_code == 0
    assert "CVE-2021-23337" in result.output


def test_enrich_grype_malformed_fails_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "scan.json"
    bad.write_text('{"vulnerabilities": []}')
    result = runner.invoke(app, ["enrich", "--grype", str(bad)])
    assert result.exit_code == 1
    assert "no 'matches' key" in result.output


def test_enrich_json_format_is_valid() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "-f", "json", "CVE-2021-44228"])
    assert result.exit_code == 0
    payload = json.loads(result.output)  # tripwire: any stray progress byte breaks this
    assert payload["schema_version"] == "1"
    assert result.stderr == ""  # progress display must stay off without a TTY


def test_enrich_markdown_format() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "-f", "md", "CVE-2021-44228"])
    assert result.exit_code == 0
    assert result.output.startswith("# vulnctl report")
    assert "## Summary" in result.output


# --- exit-code contract (SPEC FR-17): 0 ok, 1 input/config, 2 gate ------------


def test_fail_on_act_trips_on_act_verdict() -> None:
    # CVE-2021-44228 is KEV-listed → ACT on the default internet/high context.
    result = runner.invoke(app, ["enrich", "--offline", "--fail-on", "act", "CVE-2021-44228"])
    assert result.exit_code == 2
    assert "CVE-2021-44228" in result.output  # output is still emitted before the gate


def test_fail_on_act_passes_when_below_threshold() -> None:
    # CVE-2010-0017 has a public exploit but is not KEV-listed → ATTEND, below ACT.
    result = runner.invoke(app, ["enrich", "--offline", "--fail-on", "act", "CVE-2010-0017"])
    assert result.exit_code == 0


def test_fail_on_attend_trips_on_attend_verdict() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "--fail-on", "attend", "CVE-2010-0017"])
    assert result.exit_code == 2


def test_no_gate_exits_zero_even_on_act() -> None:
    result = runner.invoke(app, ["enrich", "--offline", "CVE-2021-44228"])
    assert result.exit_code == 0


def test_input_error_beats_gate_exit_code() -> None:
    # A bad CVE must exit 1 (input), never 2 — even with --fail-on set.
    result = runner.invoke(app, ["enrich", "--offline", "--fail-on", "act", "NOPE"])
    assert result.exit_code == 1


def test_min_decision_filters_display_but_not_the_gate() -> None:
    # CVE-2021-44228 → ACT, CVE-2010-0017 → ATTEND on the offline snapshots.
    result = runner.invoke(
        app,
        ["enrich", "--offline", "--min-decision", "act", "CVE-2021-44228", "CVE-2010-0017"],
    )
    assert result.exit_code == 0
    assert "CVE-2021-44228" in result.output
    assert result.output.count("CVE-2010-0017") == 0  # filtered from display
    assert "2 finding(s) (showing 1)" in result.output  # ...but never from the rollup

    gated = runner.invoke(
        app,
        [
            "enrich",
            "--offline",
            "--min-decision",
            "act",
            "--fail-on",
            "attend",
            "CVE-2010-0017",
        ],
    )
    assert gated.exit_code == 2  # the hidden ATTEND still trips the gate
    assert "1 finding(s) (showing 0)" in gated.output


def test_limit_caps_rows_highest_priority_first() -> None:
    result = runner.invoke(
        app, ["enrich", "--offline", "--limit", "1", "CVE-2010-0017", "CVE-2021-44228"]
    )
    assert result.exit_code == 0
    assert "CVE-2021-44228" in result.output  # ACT outranks ATTEND
    assert "CVE-2010-0017" not in result.output
    assert "(showing 1)" in result.output


def test_only_kev_filters_to_listed_findings() -> None:
    result = runner.invoke(
        app, ["enrich", "--offline", "--only-kev", "CVE-2021-44228", "CVE-2010-0017"]
    )
    assert result.exit_code == 0
    assert "CVE-2021-44228" in result.output  # KEV-listed
    assert "CVE-2010-0017" not in result.output  # exploit-only, not in KEV


def test_completion_options_present() -> None:
    # Typer's completion must stay enabled — it is the documented way to get
    # tab completion for flags and enum values (docs/cli.md). Asserted against
    # the registered parameters rather than --help text: Typer forces color on
    # its help console when GITHUB_ACTIONS is set, and rich then renders each
    # switch as several styled spans ("-", "-install", "-completion"), so the
    # flag never appears in the output as one literal substring.
    flags = {opt for param in get_command(app).params for opt in param.opts}
    assert {"--install-completion", "--show-completion"} <= flags


def test_fail_on_values_complete_including_track_star() -> None:
    result = runner.invoke(
        app,
        [],
        env={
            "_VULNCTL_COMPLETE": "complete_zsh",
            "_TYPER_COMPLETE_ARGS": "vulnctl enrich --fail-on ",
        },
    )
    for value in ("track", "track*", "attend", "act"):
        assert f'"{value}"' in result.output


def test_explain_offline_cve() -> None:
    result = runner.invoke(app, ["explain", "--offline", "CVE-2021-44228"])
    assert result.exit_code == 0
    assert "verdict:" in result.output and "ACT" in result.output
    assert "exploitation = active" in result.output and "[kev]" in result.output
    assert "evidence" in result.output
    assert "what would change this verdict" in result.output


def test_explain_offline_ghsa() -> None:
    # Cold cache offline: the GHSA ID stays native (case-normalized) and
    # CVE-only sources answer honestly instead of asserting false negatives.
    result = runner.invoke(app, ["explain", "--offline", "ghsa-MH6F-8J2X-4483"])
    assert result.exit_code == 0
    assert "GHSA-mh6f-8j2x-4483" in result.output
    assert "n/a (not found" in result.output
    assert "what would change this verdict" in result.output


def test_explain_invalid_id_rejected() -> None:
    result = runner.invoke(app, ["explain", "NOPE-123"])
    assert result.exit_code == 1
    assert "NOPE-123" in result.output


def test_cache_stats_renders_counts(tmp_path: Path) -> None:
    with Cache() as cache:
        cache.set("epss", "CVE-2021-44228", "{}")
        cache.set("kev", "CVE-2021-44228", "{}")
    result = runner.invoke(app, ["cache", "stats"])
    assert result.exit_code == 0
    assert "epss" in result.output
    assert "kev" in result.output


def test_cache_purge_all() -> None:
    with Cache() as cache:
        cache.set("epss", "CVE-1", "{}")
        cache.set("kev", "CVE-1", "{}")
    result = runner.invoke(app, ["cache", "purge"])
    assert result.exit_code == 0
    assert "Purged 2" in result.output
    with Cache() as cache:
        assert cache.stats().total_entries == 0


def test_cache_purge_single_source() -> None:
    with Cache() as cache:
        cache.set("epss", "CVE-1", "{}")
        cache.set("kev", "CVE-1", "{}")
    result = runner.invoke(app, ["cache", "purge", "--source", "epss"])
    assert result.exit_code == 0
    assert "Purged 1" in result.output
    with Cache() as cache:
        assert cache.stats().entries_by_source == {"kev": 1}


# --- inconclusive gate, override typos, and an unusable cache --------------------------


def test_fail_on_is_inconclusive_when_packages_were_never_checked() -> None:
    args = ["enrich", "--offline", "--sbom", str(NPM_SBOM), "--fail-on", "act"]
    result = runner.invoke(app, args)
    assert result.exit_code == 3
    assert "NOT checked" in result.stdout
    assert "--fail-on inconclusive" in result.stderr

    allowed = runner.invoke(app, [*args, "--allow-incomplete"])
    assert allowed.exit_code == 0
    assert "--fail-on inconclusive" in allowed.stderr  # tolerated, still said out loud


def test_override_typo_is_an_error_not_a_no_op(tmp_path: Path) -> None:
    context = tmp_path / "context.yaml"
    context.write_text("overrides:\n  exploitaton: active\n")
    for command in ("enrich", "explain"):
        result = runner.invoke(
            app, [command, "--offline", "--context", str(context), "CVE-2021-44228"]
        )
        assert result.exit_code == 1
        assert "unknown decision point 'exploitaton'" in result.output


def test_error_text_survives_rich_markup(tmp_path: Path) -> None:
    context = tmp_path / "context.yaml"
    context.write_text("exposur: internet\n")
    result = runner.invoke(
        app, ["enrich", "--offline", "--context", str(context), "CVE-2021-44228"]
    )
    assert "[type=extra_forbidden" in result.output


def test_corrupt_cache_warns_and_the_run_continues(tmp_path: Path) -> None:
    path = tmp_path / "vulnctl" / "cache.db"
    path.parent.mkdir()
    path.write_text("this is not a database, it only sits where one should be")
    result = runner.invoke(app, ["enrich", "--offline", "-f", "json", "CVE-2021-44228"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["results"][0]["verdict"]["decision"] == "act"
    assert "continuing without it" in " ".join(result.stderr.split())  # may wrap

    stats = runner.invoke(app, ["cache", "stats"])  # this one *is* about the file
    assert stats.exit_code == 1
    assert "delete the file to reset it" in " ".join(stats.output.split())


@pytest.mark.parametrize("display", [["--only-kev"], ["--limit", "1"], ["--min-decision", "act"]])
def test_gate_sees_findings_the_display_filters_hide(
    monkeypatch: pytest.MonkeyPatch, display: list[str]
) -> None:
    seen: list[int] = []

    def gate(results: list[object], *args: object, **kwargs: object) -> tuple[int, None]:
        seen.append(len(results))
        return 0, None

    monkeypatch.setattr("vulnctl.commands.gate_exit_code", gate)
    result = runner.invoke(
        app, ["enrich", "--offline", *display, "CVE-2021-44228", "CVE-2010-0017"]
    )
    assert "(showing 1)" in result.output
    assert seen == [2]


def test_component_without_a_purl_makes_the_gate_inconclusive(tmp_path: Path) -> None:
    sbom = tmp_path / "in.cdx.json"
    component = {"type": "library", "name": "log4j-core", "version": "2.14.0"}
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]})
    )
    result = runner.invoke(app, ["enrich", "--offline", "--sbom", str(sbom), "--fail-on", "act"])
    assert result.exit_code == 3
    assert "1 input(s) NOT checked" in result.stdout
