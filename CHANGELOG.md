# Changelog

All notable changes to vulnctl are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-22

Closes several ways a run could report "nothing urgent" when it had not
actually been able to tell. **If you gate CI with `--fail-on`, read the first
item: there is a new exit code.**

### Changed

- **`--fail-on` no longer passes on missing data.** When no finding meets the
  threshold but missing or stale data might have changed that, the gate exits `3` instead of `0` and says why on stderr. Before, an OSV outage
  or an `--offline` run with a cold cache gave "0 findings" and a green check.
  Gaps that can't affect the result still pass. `--allow-incomplete` restores
  exit `0`. See `docs/exit-codes.md`.
- **An override naming an unknown decision point is now an error.** A typo such
  as `exploitaton: active` used to be ignored.
- **Bundled data refreshed** to 2026-12-22 (exploit index: 32,914 CVEs, up from
  29,305), and now rebuilt monthly by a workflow that proposes the update.
- **Build backend pinned** to `hatchling==1.32.4`, the version that built
  v0.3.0. The unpinned backend had started writing Core Metadata 2.5, which
  the pinned PyPI upload action rejected on v0.3.0's first upload. Releases
  now build reproducibly, and backend bumps are deliberate (see
  `docs/releasing.md`, *Build backend*).

### Added

- CycloneDX 1.7 SBOMs, which current Syft versions write by default. `--sbom`
  used to reject them.
- CVSS v4.0 scores, used when NVD publishes no v3 score. Many newer CVEs have
  only v4 and used to show no CVSS at all.
- `run.unchecked`, `kev.stale`, and `package.source` in JSON output (additive;
  `schema_version` stays `"1"`), `uncheckedInputs` and `kevStale` in SARIF, and
  a `NOT checked` count in the table summary.

### Fixed

- **OS packages in SBOMs.** Debian, Ubuntu, Alpine, Rocky, AlmaLinux, Red Hat,
  SUSE, openSUSE, Wolfi, Chainguard, and other distro advisories now resolve to
  their CVEs, so KEV, EPSS, and NVD apply; PwnKit in a Debian SBOM used to rank Track\* as an unknown ID.
  Lookups use the package name (source, binary, or both) and release each
  distro files advisories under, read from Syft or Trivy SBOMs. So Alpine
  packages are found at all, and Debian/Ubuntu ones no longer report other
  releases' vulnerabilities. A package OSV may simply not know is reported as
  not checked.
- **SBOM components without a purl** count as not checked if they are versioned
  software. An SBOM made up only of those used to pass any gate.
- A KEV outage falls back to the newest cached or bundled catalog, after
  retrying, instead of dropping KEV data. The run notes the substitution, marks
  the answers stale (`kev.stale` in JSON), and does not let `--fail-on` pass on
  an old copy's "not listed". An empty feed counts as an outage.
- An invalid Unicode escape in an input file is a clean input error.
- OSV results beyond the first 1,000 per package are fetched.
- One malformed purl no longer fails the lookup of up to 99 other packages.
- A CVE that NVD has not scored yet is re-checked after a day, not a week.
- Nested CycloneDX components are read.
- A damaged or unwritable cache file produces a warning instead of a crash.
- Scoped npm and mixed-case PyPI names no longer trigger false "version ranges
  differ" notes.
- Error messages no longer lose text in square brackets.
- SARIF help links for GHSA and distro IDs point to pages that exist.

## [0.3.0] - 2026-10-09

Makes large runs practical: save a free NVD API key once and NVD lookups,
the bulk of a big SBOM's runtime, get about 10x faster. Also patches a
critical TLS advisory in a transitive dependency and trims unused files.
The JSON output shape and its `schema_version` (`"1"`) are unchanged.

### Added

- **Save your NVD API key once.** `vulnctl auth nvd` prompts for the key with
  hidden input, verifies it with one NVD request, and stores it in the OS
  keychain (macOS Keychain, Linux Secret Service, Windows Credential Locker).
  `vulnctl auth status` shows where the active key comes from (masked), and
  `vulnctl auth remove nvd` deletes it. A key makes NVD lookups — the
  slowest part of enriching a large input — about 10x faster.
- **First-run key prompt**: the first interactive online `enrich` or `explain`
  with no key configured offers to save one. Skipping is remembered and the
  prompt never repeats; it never appears in scripts, pipes, CI, `--offline`
  runs, or with `--grype -`.
- **Sample SBOMs** `examples/medium-app.cdx.json` (~230 CVEs) and
  `examples/large-app.cdx.json` (~1,700 CVEs): real npm, PyPI, Maven, and Go
  packages pinned to old, vulnerable versions, for trying vulnctl on
  realistic volume and timing enrichment.
- **CLI reference additions**: a command index and an environment-variables
  table in `docs/cli.md`; a commands table in the README.

### Changed

- **NVD key resolution**: `VULNCTL_NVD_API_KEY` still works and takes
  precedence; the OS keychain is consulted when it is unset. Adds the
  `keyring` dependency.
- **Security: `anyio` 4.15.1** in the lockfile (transitive, via httpx) for
  GHSA-82r6-8w77-94w6 (Critical: TLS host name encoding enabling potential
  certificate spoofing) and two subprocess advisories vulnctl never
  triggers. Fresh installs already resolved a fixed version.
- **Pre-release cleanup**: removed unused project files (the unfinished
  case-study and announcement drafts with their stats script, the unrecorded
  demo tape, the completed v0.1 `ROADMAP.md`, and the superseded TestPyPI
  workflow), the uninstalled `pre-commit` dev tooling, and the unused
  `vulnctl.adapters.base.get_adapter()` helper. Local sdist builds now
  exclude the maintainer's local-only notes.
- **A rejected NVD key is named as such**: NVD answers an invalid key with
  HTTP 404; findings now report `NVD rejected the API key (Invalid apiKey)`
  instead of a bare `HTTP 404`.

## [0.2.2] - 2026-08-01

### Fixed

- **Root help type column now matches Typer's own spelling.** The generated
  "Options by command" panel derived its type column itself (`PATH`, `TEXT`),
  which disagreed with the per-command panels on Typer 0.27+ — what a fresh
  `pipx install vulnctl` resolves — where Typer prints `<path>`, `<str>`. It
  now delegates to Click's metavar, so both spellings track the installed
  version. Arguments drop the column entirely: their metavar already names
  what they take.

## [0.2.1] - 2026-08-01

### Added

- **Self-contained `vulnctl --help`**: the root help now ends with an
  **Options by command** panel — every command's arguments and flags, what
  each takes, and what it does — and an **Examples** panel covering the
  offline, SBOM, CI-gating, filtering, and `explain` workflows. Previously the
  root help named the three commands and nothing else, so discovering a flag
  meant running `--help` once per command. The summary is generated by walking
  the registered parameters, so it cannot fall out of sync with the real
  signatures. Per-command `--help` is unchanged and remains the place for
  defaults, value ranges, and exit codes.

## [0.2.0] - 2026-08-01

Makes the output actionable and readable, and accepts GHSA identifiers
everywhere CVE IDs are accepted. The JSON output shape and its
`schema_version` (`"1"`) are unchanged.

### Added

- **`explain` command**: `vulnctl explain <VULN_ID>` renders one finding in
  depth — every source's answer with provenance (fetched-at, cache hit/miss),
  the full affected/fixed version ranges, CWEs, exploit artifact identifiers,
  the complete decision path, and the **counterfactuals**: every single-input
  change that would produce a different decision. Accepts CVE and GHSA IDs and
  honors `--offline`, `--context`, and `--tree`.
- **GHSA identifiers as input**: `vulnctl enrich GHSA-xxxx-xxxx-xxxx` works
  alongside CVE IDs, and Grype scans whose matches are GHSA-native (no
  `relatedVulnerabilities`) alias-resolve to CVEs via OSV before enrichment,
  preserving the GHSA ID in `aliases`. An identifier with no CVE alias enriches
  under its native ID rather than being dropped.
- **Fix versions and advisory summaries in human output**: the table and
  Markdown report gain a `Fix` column (OSV fixed versions, scoped to the
  finding's own package on SBOM/scanner runs) and a `Summary` column (the GHSA
  one-line description). Both were already fetched but reachable only in JSON.
- **Verdict rollup line**: table runs close with
  `5 finding(s) · 1 ACT · 4 TRACK* · 1 KEV-listed`.
- **Display filters**: `--min-decision`, `--only-kev`, and `--limit` shape every
  output format. The rollup line still counts every finding and reports
  `(showing M)`, and `--fail-on` still evaluates the unfiltered set, so a
  filtered-out Act can neither disappear from the summary nor skip the gate.
- **Live progress display**: per-source progress bars on stderr during online
  runs — transient, shown only when stderr is a terminal, skipped for
  `--offline` — leaving piped stdout byte-clean for `-f json`.
- **Shell completion documentation**: `vulnctl --install-completion` enables
  completion for commands, flags, and enum values (`--format`, `--fail-on`).

### Changed

- **CVE-only sources now answer honestly for non-CVE identifiers.** KEV
  previously returned `listed: false` and the exploit index an empty result for
  a GHSA ID — facts neither CVE-keyed catalog can assert — which let the engine
  resolve `exploitation=none` with no degradation flag. EPSS, KEV, NVD, and the
  exploit index now return `unavailable (not_found)` for non-CVE identifiers
  without issuing a request, so the verdict falls to the tree default and is
  visibly degraded.
- **Slimmer table columns**: purls render without the `pkg:` scheme
  (`npm/lodash@4.17.20`); the KEV cell shows `yes ransomware` without the
  date added (still present in JSON); the caption reports one average cache-hit
  rate instead of six per-source figures; and rows are separated into sections
  per decision tier.
- **Grouped degradation reporting**: `degraded: nvd 340 (offline), …` in the
  table caption and a `Data gaps` bullet in the Markdown report, replacing one
  line per finding per source. JSON keeps the full per-finding list.
- The positional argument is now `VULN_ID...` (was `CVE_ID...`).

### Fixed

- NVD no longer spends its retry and backoff budget on requests for identifiers
  it cannot index.

## [0.1.0] - 2026-07-07

First public release. `vulnctl` turns CVE lists, SBOMs, and scanner output into
auditable, SSVC-based remediation verdicts — each with the full decision path
that produced it.

### Added

- **`enrich` command** accepting three input modes (exactly one per run): one or
  more CVE IDs, a CycloneDX 1.4–1.6 SBOM (`--sbom`, components resolved to CVEs
  via OSV), or Grype JSON (`--grype <file>` or `-` for stdin).
- **Fused enrichment** from six public intelligence sources: FIRST EPSS
  (exploit probability + percentile), CISA KEV (known-exploited + ransomware
  flag), NVD (CVSS vector/score, CWE), OSV and GHSA (affected/fixed versions,
  advisories), and exploit presence (Exploit-DB, Metasploit, nuclei).
- **SSVC decision engine**: a pure, deterministic tree-walker bundling the
  CISA-style deployer tree `cisa-deployer-v1`. Every verdict carries a full
  `DecisionPath` — each node visited, its value, and the source that supplied
  it — and flags when a degraded input fell back to a tree default. Bring your
  own tree with `--tree`.
- **Organizational context** via `--context context.yaml`: `exposure`,
  `mission_impact`, `asset_tier`, and per-decision-point `overrides`, with
  conservative defaults when absent and hard errors on unknown keys.
- **Offline mode** (`--offline`): runs from cached data and bundled EPSS/KEV/
  exploit snapshots with zero network access.
- **Output formats**: rich terminal table (with `--show-path`), machine-readable
  `--format json` (versioned, schema-documented), `--format sarif` (SARIF 2.1.0
  for GitHub code scanning), and `--format md` (stakeholder report).
- **CI gating**: `--fail-on track|track*|attend|act` exits `2` when any finding
  meets or exceeds the threshold; output is written before the gate is applied.
- **Response cache**: SQLite with per-source TTLs; `cache stats` and
  `cache purge` subcommands.
- **`--version`** sourced from installed package metadata (single source of
  truth in `pyproject.toml`).
- **Documentation**: README with quickstart, plus `docs/` references for the
  context file, tree format, JSON schema, exit codes, and the release runbook;
  a `vhs` demo tape; and an example CI gate under `examples/ci/`.

### Security

- All GitHub Actions pinned by full commit SHA; least-privilege token scopes per
  workflow.
- Strict Pydantic validation of every external JSON payload before it becomes a
  model; response- and file-size bounds on all inputs; no `eval`, no `pickle` of
  untrusted data, no shelling out to parse files.
- Signed release pipeline: build with `uv`, generate a CycloneDX SBOM (Syft),
  scan the artifact (Grype, dogfooded through vulnctl's own `--fail-on` gate),
  sign with keyless cosign (OIDC), and publish to PyPI via trusted publishing
  (no stored token).

[Unreleased]: https://github.com/NokiGuard/vulnctl/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/NokiGuard/vulnctl/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/NokiGuard/vulnctl/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/NokiGuard/vulnctl/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/NokiGuard/vulnctl/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/NokiGuard/vulnctl/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/NokiGuard/vulnctl/releases/tag/v0.1.0
