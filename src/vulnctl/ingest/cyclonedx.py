"""CycloneDX 1.4-1.7 JSON SBOM ingestion (FRAMEWORK.md §3.1).

Parsing is pure and hard-fails on malformed input with a message naming what
is wrong and where (CLAUDE.md rule 3). Component→CVE resolution flows through
the OSV adapter — the one place the ingest layer touches the network.

Components are read at every nesting level; the SBOM subject
(``metadata.component``) is the thing being described, not a dependency, and
is skipped.
Components without a purl cannot be queried against OSV; they are skipped and
surfaced as a warning in run metadata rather than silently dropped. Those that
are versioned software also count as unchecked, so a CI gate can't pass on an
SBOM nobody could look up. Files and operating-system entries, which every
Syft and Trivy SBOM contains, do not.

A 1.7 "external" component may give a ``versionRange`` instead of a version.
That says what is accepted, not what is installed, so it is handled like any
component without a version: warned about, not looked up.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import unquote

from vulnctl.adapters.osv import OsvAdapter, PackageVulns
from vulnctl.ingest import IngestError, load_json
from vulnctl.models import Finding, IngestSource, PackageRef, purl_parts

MAX_SBOM_FILE_BYTES = 64 * 1024 * 1024
SUPPORTED_SPEC_VERSIONS = ("1.4", "1.5", "1.6", "1.7")
_SOFTWARE_TYPES = frozenset({"library", "framework", "application"})
_TRIVY = "aquasecurity:trivy:"


def parse_sbom(path: Path) -> tuple[list[PackageRef], list[str], list[str]]:
    """Parse a CycloneDX JSON SBOM into unique package references.

    Returns ``(packages, warnings, unchecked)``; warnings cover skipped
    purl-less components and an empty component list, and ``unchecked`` names
    the skipped ones that are versioned software.

    Raises:
        IngestError: on unreadable files, invalid JSON, a non-CycloneDX
            document, an unsupported spec version, or a malformed component.
    """
    raw = _load_json(path)
    if not isinstance(raw, dict):
        raise IngestError(f"{path}: SBOM root must be a JSON object")
    bom_format = raw.get("bomFormat")
    if bom_format != "CycloneDX":
        raise IngestError(
            f"{path}: not a CycloneDX SBOM (bomFormat={bom_format!r}; expected 'CycloneDX')"
        )
    spec_version = raw.get("specVersion")
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        raise IngestError(
            f"{path}: unsupported specVersion {spec_version!r} "
            f"(supported: {', '.join(SUPPORTED_SPEC_VERSIONS)})"
        )
    components = raw.get("components", [])
    if not isinstance(components, list):
        raise IngestError(f"{path}: 'components' must be a list")

    packages: dict[tuple[str, str | None], PackageRef] = {}
    skipped = 0
    unchecked: list[str] = []
    # Depth-first in document order; an explicit stack, so nesting depth in an
    # untrusted file can't exhaust Python's call stack.
    stack = [(f"components[{i}]", c) for i, c in enumerate(components)][::-1]
    while stack:
        where, component = stack.pop()
        if not isinstance(component, dict):
            raise IngestError(f"{path}: {where} must be an object")
        nested = component.get("components", [])
        if not isinstance(nested, list):
            raise IngestError(f"{path}: {where}.components must be a list")
        stack += [(f"{where}.components[{i}]", c) for i, c in enumerate(nested)][::-1]
        purl = component.get("purl")
        if purl is not None and not isinstance(purl, str):
            raise IngestError(f"{path}: {where}.purl must be a string")
        version = component.get("version")
        if version is not None and not isinstance(version, str):
            raise IngestError(f"{path}: {where}.version must be a string")
        if not purl:
            skipped += 1
            if version and component.get("type") in _SOFTWARE_TYPES:
                name = "/".join(str(component[k]) for k in ("group", "name") if component.get(k))
                unchecked.append(f"{name}@{version}")
            continue
        packages.setdefault(
            (purl, version or None),
            PackageRef(purl=purl, version=version or None, source=_source_package(component, purl)),
        )

    warnings: list[str] = []
    if skipped:
        warnings.append(f"sbom: skipped {skipped} component(s) without a purl")
    if not components:
        warnings.append("sbom: no components found")
    return list(packages.values()), warnings, unchecked


def _source_package(component: dict[str, Any], purl: str) -> str | None:
    """The OS package's source package, if the generator says so outside the purl.

    Trivy lists it in component properties. Syft puts it in the purl, and only
    when it differs from the package's own name, so for Syft its absence is an
    answer too. From any other generator, absence means nothing is known.
    """
    base, qualifiers = purl_parts(purl)
    if not base.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/")) or "upstream" in qualifiers:
        return None
    raw = component.get("properties")
    properties = {
        str(p.get("name")): str(p.get("value"))
        for p in (raw if isinstance(raw, list) else [])
        if isinstance(p, dict)
    }
    if name := properties.get(f"{_TRIVY}SrcName"):
        version = properties.get(f"{_TRIVY}SrcVersion")
        if not version:
            return name
        if release := properties.get(f"{_TRIVY}SrcRelease"):
            version = f"{version}-{release}"
        if epoch := properties.get(f"{_TRIVY}SrcEpoch"):
            version = f"{epoch}:{version}"
        return f"{name}@{version}"
    if any(key.startswith("syft:") for key in properties):
        return unquote(base.rpartition("/")[2].partition("@")[0]) or None
    return None


async def resolve_findings(
    packages: list[PackageRef], adapter: OsvAdapter
) -> tuple[list[Finding], list[str], list[str]]:
    """Component→CVE resolution via OSV: the ingest layer's one network touch."""
    return findings_from_package_vulns(await adapter.query_packages(packages))


def findings_from_package_vulns(
    package_vulns: list[PackageVulns],
) -> tuple[list[Finding], list[str], list[str]]:
    """Map discovery answers to Findings: one per (package, CVE).

    Returns ``(findings, warnings, unchecked)``. ``unchecked`` lists the purls
    whose vulnerabilities could not be (fully) determined — the packages a CI
    gate must not mistake for clean. A package with no version is warned about
    but not listed: there was never anything to look up.

    Multiple native records aliasing the same CVE for one package (e.g. a
    GHSA and a PYSEC record) merge into one Finding with combined aliases.
    An advisory bundling several CVEs yields one Finding for each.
    A package whose discovery failed becomes a warning, never a silent gap;
    vulnerabilities listed before the failure are kept.
    """
    findings: list[Finding] = []
    warnings: list[str] = []
    unchecked: list[str] = []
    for package_result in package_vulns:
        if package_result.unavailable is not None:
            failure = package_result.unavailable
            why = f"{failure.reason.value}: {failure.detail}" if failure.detail else failure.reason
            warnings.append(
                f"sbom: {package_result.package.purl}: OSV discovery unavailable ({why})"
            )
            if not package_result.unqueryable:
                unchecked.append(package_result.package.purl)
        merged: dict[str, dict[str, None]] = {}
        for vuln in package_result.vulns:
            for cve_id in (vuln.canonical_id, *vuln.bundled):
                aliases = merged.setdefault(cve_id, {})
                for alias in vuln.aliases:
                    aliases.setdefault(alias)
        for canonical_id, aliases in merged.items():
            findings.append(
                Finding(
                    cve_id=canonical_id,
                    source=IngestSource.CYCLONEDX,
                    package=package_result.package,
                    aliases=list(aliases),
                )
            )
    return findings, warnings, unchecked


def _load_json(path: Path) -> Any:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise IngestError(f"cannot read SBOM: {exc}") from exc
    if size > MAX_SBOM_FILE_BYTES:
        raise IngestError(f"{path}: SBOM is {size} bytes; limit is {MAX_SBOM_FILE_BYTES}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IngestError(f"cannot read SBOM: {exc}") from exc
    return load_json(text, str(path))
