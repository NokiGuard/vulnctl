# vulnctl exit codes

`vulnctl enrich` uses exit codes so it can gate CI without parsing output.

| Code | Meaning | When |
|------|---------|------|
| `0`  | Success | The run completed. No `--fail-on` threshold was set, or no finding met it and no missing data could have changed that (or `--allow-incomplete` was set). |
| `1`  | Input / config error | Malformed CVE ID, no or multiple input modes, unreadable/invalid SBOM or Grype file, invalid `--context` or `--tree`, or a tree evaluation error. Nothing was gated — the run could not produce verdicts. |
| `2`  | Gate threshold met | `--fail-on <decision>` was set and at least one finding's decision met or exceeded it. Output (table/JSON/SARIF/Markdown) is still emitted before exiting. |
| `3`  | Gate inconclusive | `--fail-on <decision>` was set, no finding met it, but missing or stale data might have changed that. Output is still emitted; the reason is on stderr. |

The codes are kept distinct on purpose: a `2` always means "the tool ran and
found something at or above your threshold," never "you invoked it wrong" or
"a source was down."

## `--fail-on`

`--fail-on <decision>` fails the run when any finding's decision is at least as
severe as `<decision>`, using the SSVC severity order
`track < track* < attend < act`:

| `--fail-on` | Exits 2 on a finding decided… |
|-------------|-------------------------------|
| `act`       | `act` |
| `attend`    | `attend` or `act` |
| `track*`    | `track*`, `attend`, or `act` |
| `track`     | any finding (i.e. any result at all) |

The gate is evaluated **after** output is written, so a CI job can upload the
SARIF report and still fail the build:

```bash
vulnctl enrich --sbom app.cdx.json --format sarif > vulnctl.sarif   # always written
vulnctl enrich --sbom app.cdx.json --fail-on act                    # exit 2 blocks the PR
```

## Inconclusive gates (exit 3)

A gate that passes because a source was down is worse than one that fails:
nobody looks into a green check. So when no finding meets the threshold,
vulnctl asks whether the data it could *not* get might have changed that:

- **Inputs never checked.** A package lookup or an ID resolution failed, so
  findings may be missing altogether. Typical causes are an OSV outage,
  `--offline` with a cold cache, packages from a distro OSV does not cover
  (Amazon Linux, Fedora, …), or SBOM components that have a version but no
  purl. These are counted in the summary line
  (`4 input(s) NOT checked`) and listed under `run.unchecked` in JSON.
- **Findings with a failed input.** Each missing answer is replaced by every
  value it could have had and the tree is walked again. Only findings that
  could then reach the threshold count.
- **"Not in KEV" from an old copy.** When the KEV feed is unreachable, the
  newest local copy answers. A CVE it lists is still known to be exploited, but
  one it does not list may have been added since, so that counts as missing.
  `--offline` is different: you asked for local data, so its "not listed" is
  accepted. Keep the cache warm if you gate offline runs.

Missing data that cannot matter does not fail the gate: a rate-limited
advisory lookup, CVSS for a finding whose verdict stays below the threshold
either way, or anything at all when your `context.yaml` puts the threshold out
of reach. Neither does `not found`, which is a real answer from a source that
responded. Components without a version (including CycloneDX 1.7 external components that
only give a version range), and SBOM entries that are not
software packages (files, the operating system), are not counted either: there
is nothing to look up.

What to do about a `3`:

- Re-run once the source is back. Answers already fetched are cached.
- For `--offline` gates, do one online run first to warm the cache.
- If you accept the gap (say, an SBOM that always contains packages OSV does
  not cover), pass `--allow-incomplete`. The gate then exits `0` and still
  prints the reason to stderr. A finding that meets the threshold exits `2`
  either way.
