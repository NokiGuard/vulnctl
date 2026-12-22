"""CycloneDX SBOM parsing and OSV-discovery→Finding mapping tests.

The two real SBOM fixtures were generated with Syft from small demo projects
(``syft dir:… -o cyclonedx-json@1.5`` / ``@1.4``); both naturally include a
purl-less component, exercising the skip-and-warn path.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import FIXTURES_DIR
from vulnctl.adapters.osv import PackageVulns, ResolvedVuln
from vulnctl.ingest import IngestError
from vulnctl.ingest.cyclonedx import MAX_SBOM_FILE_BYTES, findings_from_package_vulns, parse_sbom
from vulnctl.models import (
    IngestSource,
    PackageRef,
    Unavailable,
    UnavailableReason,
    VersionData,
)

NPM_SBOM = FIXTURES_DIR / "sbom" / "npm-app.cdx.json"
PY_SBOM = FIXTURES_DIR / "sbom" / "py-app.cdx.json"


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "sbom.json"
    path.write_text(text)
    return path


def _minimal(**patches: object) -> str:
    import json

    raw: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"purl": "pkg:npm/lodash@4.17.20", "version": "4.17.20"}],
    }
    raw.update(patches)
    return json.dumps(raw)


# --- parse_sbom: real Syft fixtures ---------------------------------------------


def test_parse_syft_15_sbom() -> None:
    packages, warnings, _ = parse_sbom(NPM_SBOM)
    assert PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20") in packages
    assert PackageRef(purl="pkg:npm/left-pad@1.3.0", version="1.3.0") in packages
    assert warnings == ["sbom: skipped 1 component(s) without a purl"]


def test_parse_syft_14_sbom() -> None:
    packages, warnings, _ = parse_sbom(PY_SBOM)
    assert PackageRef(purl="pkg:pypi/jinja2@2.4.1", version="2.4.1") in packages
    assert warnings == ["sbom: skipped 1 component(s) without a purl"]


@pytest.mark.parametrize("spec_version", ["1.6", "1.7"])
def test_parse_newer_syft_sboms(spec_version: str) -> None:
    # Syft's default moved to 1.6, then 1.7; both must parse like 1.4/1.5.
    path = FIXTURES_DIR / "sbom" / f"npm-app-{spec_version}.cdx.json"
    assert json.loads(path.read_text())["specVersion"] == spec_version
    packages, warnings, _ = parse_sbom(path)
    assert PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20") in packages
    assert warnings == ["sbom: skipped 1 component(s) without a purl"]


# --- parse_sbom: hard errors (fail loud on input) --------------------------------


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{not json", "not valid JSON"),
        ('["a", "list"]', "root must be a JSON object"),
        (_minimal(bomFormat="SPDX"), "not a CycloneDX SBOM"),
        (_minimal(specVersion="1.3"), "unsupported specVersion '1.3'"),  # too old
        (_minimal(specVersion="2.0"), "unsupported specVersion '2.0'"),  # not supported
        (_minimal(components="lots"), "'components' must be a list"),
        (_minimal(components=["not-an-object"]), r"components\[0\] must be an object"),
        (_minimal(components=[{"purl": 42}]), r"components\[0\].purl must be a string"),
        (
            _minimal(components=[{"purl": "pkg:npm/x", "version": 1.0}]),
            r"components\[0\].version must be a string",
        ),
    ],
)
def test_malformed_sboms_fail_loudly(tmp_path: Path, text: str, match: str) -> None:
    with pytest.raises(IngestError, match=match):
        parse_sbom(_write(tmp_path, text))


def test_missing_file_is_ingest_error(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="cannot read SBOM"):
        parse_sbom(tmp_path / "absent.json")


def test_oversized_sbom_rejected_before_parsing(tmp_path: Path) -> None:
    path = tmp_path / "huge.json"
    path.write_text("x" * (MAX_SBOM_FILE_BYTES + 1))
    with pytest.raises(IngestError, match="limit is"):
        parse_sbom(path)


# --- parse_sbom: edge behavior ----------------------------------------------------


def test_empty_components_is_valid_but_warned(tmp_path: Path) -> None:
    packages, warnings, _ = parse_sbom(_write(tmp_path, _minimal(components=[])))
    assert packages == []
    assert warnings == ["sbom: no components found"]


def test_duplicate_components_deduped(tmp_path: Path) -> None:
    component = {"purl": "pkg:npm/lodash@4.17.20", "version": "4.17.20"}
    packages, _, _ = parse_sbom(_write(tmp_path, _minimal(components=[component, component])))
    assert packages == [PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20")]


def test_component_without_version_field(tmp_path: Path) -> None:
    packages, _, _ = parse_sbom(_write(tmp_path, _minimal(components=[{"purl": "pkg:npm/x"}])))
    assert packages == [PackageRef(purl="pkg:npm/x", version=None)]


# --- findings_from_package_vulns ---------------------------------------------------


_LODASH = PackageRef(purl="pkg:npm/lodash@4.17.20", version="4.17.20")
_VERSIONS = VersionData(affected=["pkg:npm/lodash <4.17.21"], fixed=["pkg:npm/lodash 4.17.21"])


def _vuln(canonical_id: str, native_id: str, aliases: list[str]) -> ResolvedVuln:
    return ResolvedVuln(
        canonical_id=canonical_id, native_id=native_id, aliases=aliases, versions=_VERSIONS
    )


def test_findings_carry_package_source_and_aliases() -> None:
    package_vulns = [
        PackageVulns(
            package=_LODASH,
            vulns=[_vuln("CVE-2021-23337", "GHSA-35jh-r3h4-6jhm", ["GHSA-35jh-r3h4-6jhm"])],
        )
    ]
    findings, warnings, unchecked = findings_from_package_vulns(package_vulns)
    assert warnings == []
    assert unchecked == []
    (finding,) = findings
    assert finding.cve_id == "CVE-2021-23337"
    assert finding.source is IngestSource.CYCLONEDX
    assert finding.package == _LODASH
    assert finding.aliases == ["GHSA-35jh-r3h4-6jhm"]


def test_native_records_aliasing_same_cve_merge_into_one_finding() -> None:
    # jinja2's CVE-2020-28493 is served by both a PYSEC and a GHSA record.
    package_vulns = [
        PackageVulns(
            package=PackageRef(purl="pkg:pypi/jinja2", version="2.4.1"),
            vulns=[
                _vuln("CVE-2020-28493", "PYSEC-2021-66", ["PYSEC-2021-66", "GHSA-g3rq-g295-4j3m"]),
                _vuln("CVE-2020-28493", "GHSA-g3rq-g295-4j3m", ["GHSA-g3rq-g295-4j3m"]),
            ],
        )
    ]
    findings, _, _ = findings_from_package_vulns(package_vulns)
    (finding,) = findings
    assert finding.cve_id == "CVE-2020-28493"
    assert finding.aliases == ["PYSEC-2021-66", "GHSA-g3rq-g295-4j3m"]


def test_ghsa_only_vuln_keeps_native_id() -> None:
    package_vulns = [
        PackageVulns(
            package=PackageRef(purl="pkg:npm/event-stream", version="3.3.6"),
            vulns=[_vuln("GHSA-mh6f-8j2x-4483", "GHSA-mh6f-8j2x-4483", [])],
        )
    ]
    findings, _, _ = findings_from_package_vulns(package_vulns)
    assert findings[0].cve_id == "GHSA-mh6f-8j2x-4483"


def test_same_cve_on_two_packages_stays_two_findings() -> None:
    other = PackageRef(purl="pkg:npm/lodash-es@4.17.20", version="4.17.20")
    package_vulns = [
        PackageVulns(package=_LODASH, vulns=[_vuln("CVE-2021-23337", "GHSA-x", ["GHSA-x"])]),
        PackageVulns(package=other, vulns=[_vuln("CVE-2021-23337", "GHSA-x", ["GHSA-x"])]),
    ]
    findings, _, _ = findings_from_package_vulns(package_vulns)
    assert [f.package for f in findings] == [_LODASH, other]  # different remediations


def test_failed_discovery_becomes_warning_not_silent_gap() -> None:
    package_vulns = [
        PackageVulns(
            package=_LODASH,
            unavailable=Unavailable(reason=UnavailableReason.OFFLINE, detail="not in cache"),
        )
    ]
    findings, warnings, unchecked = findings_from_package_vulns(package_vulns)
    assert findings == []
    assert warnings == [
        "sbom: pkg:npm/lodash@4.17.20: OSV discovery unavailable (offline: not in cache)"
    ]
    assert unchecked == ["pkg:npm/lodash@4.17.20"]  # a CI gate must not read this as clean


def test_versionless_package_is_warned_about_but_not_unchecked() -> None:
    package = PackageRef(purl="pkg:npm/local-workspace")
    reason = Unavailable(reason=UnavailableReason.NOT_FOUND, detail="no version")
    findings, warnings, unchecked = findings_from_package_vulns(
        [PackageVulns(package=package, unavailable=reason, unqueryable=True)]
    )
    assert (findings, unchecked) == ([], [])
    assert len(warnings) == 1


def test_partial_listing_keeps_findings_and_reports_the_gap() -> None:
    down = Unavailable(reason=UnavailableReason.SOURCE_DOWN)
    vuln = _vuln("CVE-2021-23337", "GHSA-x", ["GHSA-x"])
    findings, warnings, unchecked = findings_from_package_vulns(
        [PackageVulns(package=_LODASH, vulns=[vuln], unavailable=down)]
    )
    assert [f.cve_id for f in findings] == ["CVE-2021-23337"]
    assert len(warnings) == len(unchecked) == 1


def test_bundled_cves_become_separate_findings() -> None:
    advisory = _vuln("CVE-2024-0001", "DSA-1-1", ["DSA-1-1"]).model_copy(
        update={"bundled": ["CVE-2024-0002"]}
    )
    single = _vuln("CVE-2024-0002", "DEBIAN-CVE-2024-0002", ["DEBIAN-CVE-2024-0002"])
    findings, _, _ = findings_from_package_vulns(
        [PackageVulns(package=_LODASH, vulns=[advisory, single])]
    )
    assert [(f.cve_id, f.aliases) for f in findings] == [
        ("CVE-2024-0001", ["DSA-1-1"]),
        ("CVE-2024-0002", ["DSA-1-1", "DEBIAN-CVE-2024-0002"]),
    ]


def test_nested_components_are_read_in_document_order(tmp_path: Path) -> None:
    def component(name: str, *children: object) -> dict[str, object]:
        return {"name": name, "version": "1", "purl": f"pkg:npm/{name}", "components": [*children]}

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [component("a", component("b", component("c"))), component("d")],
    }
    path = tmp_path / "nested.cdx.json"
    path.write_text(json.dumps(sbom))
    packages, _, _ = parse_sbom(path)
    assert [p.purl for p in packages] == [f"pkg:npm/{n}" for n in "abcd"]


@pytest.mark.parametrize(
    ("nested", "message"),
    [
        ("nope", r"components\[0\].components must be a list"),
        ([1], r"\[0\].components\[0\] must be"),
    ],
)
def test_malformed_nested_components_name_their_position(
    tmp_path: Path, nested: object, message: str
) -> None:
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"components": nested}]}
    path = tmp_path / "bad.cdx.json"
    path.write_text(json.dumps(sbom))
    with pytest.raises(IngestError, match=message):
        parse_sbom(path)


def _sbom(tmp_path: Path, *components: dict[str, object]) -> Path:
    path = tmp_path / "in.cdx.json"
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [*components]}
    path.write_text(json.dumps(doc))
    return path


def test_only_versioned_software_without_a_purl_is_unchecked(tmp_path: Path) -> None:
    path = _sbom(
        tmp_path,
        {
            "type": "library",
            "group": "org.apache.logging.log4j",
            "name": "log4j-core",
            "version": "2.14.0",
        },
        {"type": "application", "name": "package-lock.json"},  # Trivy: a lockfile
        {"type": "operating-system", "name": "debian", "version": "11"},
        {"type": "file", "name": "/etc/passwd"},
    )
    packages, warnings, unchecked = parse_sbom(path)
    assert packages == []
    assert warnings == ["sbom: skipped 4 component(s) without a purl"]
    assert unchecked == ["org.apache.logging.log4j/log4j-core@2.14.0"]


def _trivy(**source: str) -> list[dict[str, str]]:
    return [{"name": f"aquasecurity:trivy:Src{k}", "value": v} for k, v in source.items()]


@pytest.mark.parametrize(
    ("purl", "properties", "source"),
    [
        (
            "pkg:deb/debian/libssl1.1@1.1.1n-0?distro=debian-11.3",
            _trivy(Name="openssl", Version="1.1.1n", Release="0"),
            "openssl@1.1.1n-0",
        ),
        (
            "pkg:rpm/rocky/openssl-libs@3.0.7-1.el9?epoch=1",
            _trivy(Name="openssl", Version="3.0.7", Release="1.el9", Epoch="1"),
            "openssl@1:3.0.7-1.el9",
        ),
        ("pkg:deb/debian/libssl1.1@1", _trivy(Name="openssl"), "openssl"),
        # Syft states the source in the purl, and only when the name differs.
        ("pkg:deb/debian/sudo@1.9", [{"name": "syft:package:type", "value": "deb"}], "sudo"),
        ("pkg:deb/debian/libssl1.1@1?upstream=openssl", [{"name": "syft:x", "value": ""}], None),
        ("pkg:deb/debian/libssl1.1@1", None, None),  # another generator: not known
        ("pkg:npm/lodash@4", [{"name": "syft:package:type", "value": "npm"}], None),
    ],
)
def test_source_package_is_read_from_the_generator(
    tmp_path: Path, purl: str, properties: object, source: str | None
) -> None:
    component = {"type": "library", "name": "x", "purl": purl, "properties": properties}
    packages, _, _ = parse_sbom(_sbom(tmp_path, component))
    assert packages[0].source == source


def test_unpaired_surrogate_is_an_input_error(tmp_path: Path) -> None:
    path = _sbom(tmp_path, {"purl": "pkg:deb/debian/x\ud800", "version": "1"})
    with pytest.raises(IngestError, match="invalid Unicode escape"):
        parse_sbom(path)


def test_paired_surrogates_are_fine(tmp_path: Path) -> None:
    path = _sbom(tmp_path, {"purl": "pkg:npm/x", "version": "1", "description": "\U0001f600"})
    assert "\\ud83d" in path.read_text()
    assert len(parse_sbom(path)[0]) == 1


def test_external_component_with_a_version_range_has_no_version(tmp_path: Path) -> None:
    # CycloneDX 1.7: the range is what the product accepts, not what is installed.
    external = {
        "type": "library",
        "name": "openssl",
        "purl": "pkg:generic/openssl",
        "isExternal": True,
        "versionRange": "vers:generic/>=3.0.0|<4.0.0",
    }
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [external]}
    path = tmp_path / "external.cdx.json"
    path.write_text(json.dumps(doc))
    packages, _, unchecked = parse_sbom(path)
    assert packages == [PackageRef(purl="pkg:generic/openssl")]
    assert unchecked == []
