"""
dependency_extractor.py
-----------------------
Module 1 (Part B): Multi-Ecosystem Dependency Extraction for DependencyInsight.

Responsibilities:
1. Parse Python requirements.txt manifests.
2. Parse JavaScript / Node.js package.json manifests (dependencies & devDependencies).
3. Safely parse Java pom.xml manifests (preventing XXE / external entity processing).
4. Normalize extracted dependencies into a common format and report parsing issues cleanly.

Note: This is strictly Module 1 (extraction & inventory). It does NOT perform
vulnerability scanning, dependency graph construction, AST analysis, or AI risk scoring.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any
import xml.etree.ElementTree as StdlibET

try:
    # defusedxml provides hardened XML parsing against XXE and XML bomb attacks.
    import defusedxml.ElementTree as SafeET
    from defusedxml.common import DefusedXmlException
    HAS_DEFUSEDXML = True
except ImportError:
    SafeET = StdlibET  # type: ignore[assignment]
    DefusedXmlException = Exception  # type: ignore[misc, assignment]
    HAS_DEFUSEDXML = False

from input_module import DiscoveredFile


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class DependencyRecord:
    """Normalized representation of a single extracted dependency."""

    package_name: str
    ecosystem: str
    version_constraint: str
    dependency_type: str
    source_file: str
    group_id: str = ""
    artifact_id: str = ""


@dataclass
class ParseIssue:
    """Represents a line, directive, unresolved version, or manifest section notice."""

    source_file: str
    ecosystem: str
    line_number: int | None
    raw_text: str
    reason: str
    issue_type: str = "Invalid / Unsupported Entry"


@dataclass
class ExtractionResult:
    """Aggregated result of extracting dependencies across all discovered manifests."""

    dependencies: list[DependencyRecord] = field(default_factory=list)
    parse_issues: list[ParseIssue] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    empty_valid_manifests: list[str] = field(default_factory=list)

    @property
    def total_count(self) -> int:
        return len(self.dependencies)

    def count_by_ecosystem(self, ecosystem: str) -> int:
        return sum(1 for dep in self.dependencies if dep.ecosystem == ecosystem)

    @property
    def detected_ecosystems(self) -> list[str]:
        """Return unique ecosystems present in extracted dependencies or discovered files."""
        seen: list[str] = []
        for dep in self.dependencies:
            if dep.ecosystem not in seen:
                seen.append(dep.ecosystem)
        return seen


# ---------------------------------------------------------------------------
# Python: requirements.txt parser
# ---------------------------------------------------------------------------

# Matches -r / --requirement directives (e.g., -r base.txt, -rbase.txt, --requirement=dev.txt)
_PY_REQUIREMENT_DIRECTIVE_RE = re.compile(
    r"^(?:--requirement(?:=|\s+)|-r(?:\s+|(?=[^\s-])))(?P<target>.+)$"
)

# Matches PEP 508 style package names with optional extras, e.g., uvicorn[standard]
_PY_PACKAGE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\[(?P<extras>[A-Za-z0-9._,\s-]+)\])?"
    r"(?P<rest>.*)$"
)

# Matches one or more comma-separated version specifiers such as ==1.2.0 or >=1.0,<2.0
_PY_VERSION_SPEC_RE = re.compile(
    r"^(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+_!-]+"
    r"(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+_!-]+)*$"
)


def _strip_inline_comment(line: str) -> str:
    """Remove comments starting with '#' (either full-line or preceded by whitespace)."""
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    # In pip requirements files, inline comments start with whitespace followed by '#'.
    parts = re.split(r"\s+#", line, maxsplit=1)
    return parts[0].strip()


def _merge_continued_lines(content: str) -> list[tuple[int, str]]:
    """
    Combine lines ending with backslash '\\' while preserving the starting line number.
    """
    merged: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1

    for idx, raw_line in enumerate(content.splitlines(), start=1):
        clean_line = raw_line.rstrip("\r\n")
        if not buffer:
            start_line = idx

        if clean_line.endswith("\\"):
            buffer += clean_line[:-1].rstrip() + " "
        else:
            combined = (buffer + clean_line).strip()
            merged.append((start_line, combined))
            buffer = ""

    if buffer.strip():
        merged.append((start_line, buffer.strip()))

    return merged


def _resolve_referenced_req_path(source_file: str, target: str) -> str:
    """Resolve a -r/--requirement path relative to source_file using POSIX separators."""
    import posixpath

    clean_target = target.strip().strip("\"'").replace("\\", "/")
    parent_dir = posixpath.dirname(source_file.replace("\\", "/"))
    combined = posixpath.join(parent_dir, clean_target) if parent_dir else clean_target
    return posixpath.normpath(combined).lstrip("./")


def parse_requirements_txt(
    content: str,
    source_file: str,
    processed_paths: set[str] | None = None,
) -> tuple[list[DependencyRecord], list[ParseIssue]]:
    """
    Extract dependencies from a Python requirements.txt file.

    Supports:
    - Blank lines and comments (# ...)
    - Unpinned packages (e.g., requests)
    - Common version specifiers (==, >=, <=, ~=, !=, >, <, ===, compound ranges)
    - Extras (e.g., uvicorn[standard]==0.29.0)
    - Environment markers (e.g., pywin32>=306; sys_platform == "win32")
    - PEP 508 direct URL syntax (e.g., pkg @ https://...)
    - Recognition of -r and --requirement directives (reporting unprocessed referenced files)

    Pip directives and unparseable lines are never counted as packages and are
    explicitly categorized in ParseIssue.
    """
    dependencies: list[DependencyRecord] = []
    issues: list[ParseIssue] = []
    normalized_processed = {p.replace("\\", "/").lower() for p in (processed_paths or set())}

    for line_no, raw_line in _merge_continued_lines(content):
        line_no_comment = _strip_inline_comment(raw_line)
        if not line_no_comment:
            continue

        # Recognize -r and --requirement directives explicitly before general pip flags.
        req_dir_match = _PY_REQUIREMENT_DIRECTIVE_RE.match(line_no_comment)
        if req_dir_match:
            target = req_dir_match.group("target").strip().strip("\"'")
            resolved_target = _resolve_referenced_req_path(source_file, target).lower()
            if resolved_target in normalized_processed:
                issues.append(
                    ParseIssue(
                        source_file=source_file,
                        ecosystem="Python",
                        line_number=line_no,
                        raw_text=raw_line,
                        reason=(
                            f"Referenced requirements file '{target}' was discovered and processed "
                            "separately in this upload; directive not counted as a package."
                        ),
                        issue_type="Referenced File Notice",
                    )
                )
            else:
                issues.append(
                    ParseIssue(
                        source_file=source_file,
                        ecosystem="Python",
                        line_number=line_no,
                        raw_text=raw_line,
                        reason=(
                            f"Referenced requirements file '{target}' has NOT been processed "
                            "(only standalone requirements.txt manifests are parsed)."
                        ),
                        issue_type="Unprocessed Referenced File",
                    )
                )
            continue

        if line_no_comment in ("-r", "--requirement", "--requirement="):
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Python",
                    line_number=line_no,
                    raw_text=raw_line,
                    reason="Incomplete '-r'/'--requirement' directive: missing referenced file path.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        # Other pip flags/options (-c, -e, --index-url, etc.) are not package dependencies.
        if line_no_comment.startswith("-"):
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Python",
                    line_number=line_no,
                    raw_text=raw_line,
                    reason="Pip directive/option is not a package dependency and was not counted.",
                    issue_type="Unsupported Pip Directive",
                )
            )
            continue

        # Split optional environment marker (e.g., "; python_version >= '3.10'")
        req_part = line_no_comment.split(";", maxsplit=1)[0].strip()
        if not req_part:
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Python",
                    line_number=line_no,
                    raw_text=raw_line,
                    reason="Missing package specification before environment marker ';'.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        # Handle PEP 508 direct URL reference: "package @ https://..."
        if " @ " in req_part:
            pkg_side, url_side = req_part.split(" @ ", maxsplit=1)
            pkg_match = _PY_PACKAGE_RE.match(pkg_side.strip())
            if pkg_match and not pkg_match.group("rest").strip() and url_side.strip():
                dependencies.append(
                    DependencyRecord(
                        package_name=pkg_match.group("name"),
                        ecosystem="Python",
                        version_constraint=f"@ {url_side.strip()}",
                        dependency_type="regular",
                        source_file=source_file,
                    )
                )
                continue

        match = _PY_PACKAGE_RE.match(req_part)
        if not match:
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Python",
                    line_number=line_no,
                    raw_text=raw_line,
                    reason="Line does not match a valid Python package requirement format.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        pkg_name = match.group("name")
        version_part = match.group("rest").strip()

        if not version_part:
            version_constraint = "Unspecified"
        elif _PY_VERSION_SPEC_RE.match(version_part):
            # Normalize spacing slightly while keeping exact operators intact.
            version_constraint = re.sub(r"\s+", "", version_part)
        else:
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Python",
                    line_number=line_no,
                    raw_text=raw_line,
                    reason=f"Invalid or unsupported version specifier '{version_part}'.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        dependencies.append(
            DependencyRecord(
                package_name=pkg_name,
                ecosystem="Python",
                version_constraint=version_constraint,
                dependency_type="regular",
                source_file=source_file,
            )
        )

    return dependencies, issues


# ---------------------------------------------------------------------------
# JavaScript / Node.js: package.json parser
# ---------------------------------------------------------------------------


def _reject_nonstandard_json_constant(value: str) -> Any:
    """Reject non-standard JSON tokens such as NaN or Infinity."""
    raise ValueError(f"Invalid JSON constant '{value}'")


def parse_package_json(
    content: str,
    source_file: str,
) -> tuple[list[DependencyRecord], list[ParseIssue], str | None]:
    """
    Extract dependencies and devDependencies from a JavaScript package.json file.

    Returns:
        (dependencies, parse_issues, fatal_error_message)
    """
    dependencies: list[DependencyRecord] = []
    issues: list[ParseIssue] = []

    try:
        data: Any = json.loads(content, parse_constant=_reject_nonstandard_json_constant)
    except json.JSONDecodeError as exc:
        return (
            [],
            [],
            f"Invalid JSON in '{source_file}' (line {exc.lineno}, column {exc.colno}): {exc.msg}.",
        )
    except ValueError as exc:
        return (
            [],
            [],
            f"Invalid JSON in '{source_file}': {exc}.",
        )

    if not isinstance(data, dict):
        return (
            [],
            [],
            f"Malformed '{source_file}': root JSON value must be an object ({{ ... }}).",
        )

    section_map = [
        ("dependencies", "regular"),
        ("devDependencies", "development"),
    ]

    for section_key, dep_type in section_map:
        if section_key not in data or data[section_key] is None:
            continue

        section_val = data[section_key]
        if not isinstance(section_val, dict):
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="JavaScript / Node.js",
                    line_number=None,
                    raw_text=f'"{section_key}": {type(section_val).__name__}',
                    reason=f"Expected '{section_key}' to be a JSON object mapping package names to versions.",
                )
            )
            continue

        for pkg_name, ver_spec in section_val.items():
            if not isinstance(pkg_name, str) or not pkg_name.strip():
                issues.append(
                    ParseIssue(
                        source_file=source_file,
                        ecosystem="JavaScript / Node.js",
                        line_number=None,
                        raw_text=str(pkg_name),
                        reason=f"Invalid package name inside '{section_key}'.",
                    )
                )
                continue

            if isinstance(ver_spec, str) and ver_spec.strip():
                version_str = ver_spec.strip()
            else:
                version_str = "Unspecified"

            dependencies.append(
                DependencyRecord(
                    package_name=pkg_name.strip(),
                    ecosystem="JavaScript / Node.js",
                    version_constraint=version_str,
                    dependency_type=dep_type,
                    source_file=source_file,
                )
            )

    return dependencies, issues, None


# ---------------------------------------------------------------------------
# Java: pom.xml safe parser
# ---------------------------------------------------------------------------

# Pre-parse guard blocking DTD and entity declarations (XXE / Billion Laughs).
_UNSAFE_XML_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _local_tag(tag: str) -> str:
    """Strip XML namespace URI from an ElementTree tag, e.g., '{uri}dependency' -> 'dependency'."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _child_text(element: StdlibET.Element, child_name: str) -> str:
    """Return stripped text of the first direct child matching local tag name, or ''."""
    for child in element:
        if _local_tag(child.tag) == child_name:
            return (child.text or "").strip()
    return ""


def _extract_pom_properties(root: StdlibET.Element) -> dict[str, str]:
    """
    Read <properties> key/value pairs and implicit project coordinates from pom.xml
    to resolve ${property} references defined within the same manifest.
    """
    props: dict[str, str] = {}

    project_version = _child_text(root, "version")
    project_group = _child_text(root, "groupId")
    project_artifact = _child_text(root, "artifactId")
    if project_version:
        props["project.version"] = project_version
        props["pom.version"] = project_version
    if project_group:
        props["project.groupId"] = project_group
        props["pom.groupId"] = project_group
    if project_artifact:
        props["project.artifactId"] = project_artifact
        props["pom.artifactId"] = project_artifact

    for child in root:
        if _local_tag(child.tag) == "properties":
            for prop_elem in child:
                key = _local_tag(prop_elem.tag)
                val = (prop_elem.text or "").strip()
                if key and val:
                    props[key] = val
    return props


_POM_PROP_RE = re.compile(r"\$\{([^}]+)\}")


def _resolve_pom_properties(raw_value: str, properties: dict[str, str]) -> tuple[str, list[str]]:
    """
    Resolve ${property.name} references using properties defined in the same pom.xml.

    Returns:
        (resolved_text, list_of_unresolved_property_names)
    """
    resolved = raw_value
    unresolved: list[str] = []

    for _ in range(5):  # Bound chained property resolution to avoid cycles.
        if "${" not in resolved:
            break
        changed = False

        def _replace(match: re.Match[str]) -> str:
            nonlocal changed
            prop_name = match.group(1)
            if prop_name in properties:
                changed = True
                return properties[prop_name]
            if prop_name not in unresolved:
                unresolved.append(prop_name)
            return match.group(0)

        new_val = _POM_PROP_RE.sub(_replace, resolved)
        resolved = new_val
        if not changed:
            break

    return resolved, unresolved


def _extract_dependency_management(
    root: StdlibET.Element,
) -> dict[tuple[str, str], tuple[str, str]]:
    """
    Collect managed (groupId, artifactId) -> (version, scope) entries from
    <dependencyManagement>/<dependencies>/<dependency> in the same pom.xml.
    """
    managed: dict[tuple[str, str], tuple[str, str]] = {}

    def _walk_mgmt(node: StdlibET.Element) -> None:
        if _local_tag(node.tag) == "dependencyManagement":
            for mgmt_child in node:
                if _local_tag(mgmt_child.tag) == "dependencies":
                    for dep_elem in mgmt_child:
                        if _local_tag(dep_elem.tag) == "dependency":
                            gid = _child_text(dep_elem, "groupId")
                            aid = _child_text(dep_elem, "artifactId")
                            ver = _child_text(dep_elem, "version")
                            scp = _child_text(dep_elem, "scope")
                            if gid and aid:
                                managed[(gid, aid)] = (ver, scp)
            return
        for child in node:
            _walk_mgmt(child)

    _walk_mgmt(root)
    return managed


def parse_pom_xml(
    content: str,
    source_file: str,
) -> tuple[list[DependencyRecord], list[ParseIssue], str | None]:
    """
    Safely parse a Java Maven pom.xml file and extract <dependency> entries.

    Features:
    - Explicitly rejects <!DOCTYPE> and <!ENTITY> declarations before parsing.
    - Uses defusedxml.ElementTree when available to block external entities and XML bombs.
    - Resolves ${property} references defined in the same pom.xml.
    - Checks <dependencyManagement> in the same pom.xml for omitted dependency versions.
    - Clearly flags unresolved or inherited versions without inventing values.
    """
    if _UNSAFE_XML_DECL_RE.search(content):
        return (
            [],
            [],
            f"Blocked unsafe XML in '{source_file}': <!DOCTYPE> and <!ENTITY> declarations are disabled for security.",
        )

    try:
        root = SafeET.fromstring(content)
    except DefusedXmlException as exc:
        return (
            [],
            [],
            f"Blocked unsafe XML structure in '{source_file}': {exc}.",
        )
    except StdlibET.ParseError as exc:
        return (
            [],
            [],
            f"Invalid XML in '{source_file}': {exc}.",
        )

    dependencies: list[DependencyRecord] = []
    issues: list[ParseIssue] = []

    if _local_tag(root.tag) != "project":
        issues.append(
            ParseIssue(
                source_file=source_file,
                ecosystem="Java",
                line_number=None,
                raw_text=f"<{_local_tag(root.tag)}>",
                reason="Root XML element is not <project>; attempted best-effort dependency scan.",
                issue_type="Invalid / Unsupported Entry",
            )
        )

    properties = _extract_pom_properties(root)
    managed_deps = _extract_dependency_management(root)

    # Collect <dependencies> blocks directly under <project> or <profiles>/<profile>,
    # excluding <dependencyManagement>, <build>, and <reporting>.
    dependency_elements: list[StdlibET.Element] = []

    def _collect_dependencies(node: StdlibET.Element, inside_mgmt: bool = False) -> None:
        tag_name = _local_tag(node.tag)
        if tag_name in ("dependencyManagement", "build", "reporting"):
            return  # Skip BOM management and build/plugin sections.
        if tag_name == "dependencies" and not inside_mgmt:
            for dep_child in node:
                if _local_tag(dep_child.tag) == "dependency":
                    dependency_elements.append(dep_child)
            return
        for child in node:
            _collect_dependencies(child, inside_mgmt=inside_mgmt)

    _collect_dependencies(root)

    for dep_elem in dependency_elements:
        group_id = _child_text(dep_elem, "groupId")
        artifact_id = _child_text(dep_elem, "artifactId")
        raw_version = _child_text(dep_elem, "version")
        raw_scope = _child_text(dep_elem, "scope")

        if not artifact_id and not group_id:
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Java",
                    line_number=None,
                    raw_text="<dependency> (missing groupId and artifactId)",
                    reason="Skipped <dependency> element without groupId or artifactId.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        if not artifact_id:
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Java",
                    line_number=None,
                    raw_text=f"groupId={group_id}",
                    reason="Skipped <dependency> element missing required <artifactId>.",
                    issue_type="Invalid / Unsupported Entry",
                )
            )
            continue

        package_name = f"{group_id}:{artifact_id}" if group_id else artifact_id
        mgmt_entry = managed_deps.get((group_id, artifact_id)) if group_id else None

        # Resolve dependency version cleanly without inventing values.
        if raw_version:
            resolved_ver, unresolved_props = _resolve_pom_properties(raw_version, properties)
            if unresolved_props:
                version_constraint = f"Unresolved ({raw_version})"
                issues.append(
                    ParseIssue(
                        source_file=source_file,
                        ecosystem="Java",
                        line_number=None,
                        raw_text=f"{package_name} -> {raw_version}",
                        reason=(
                            "Maven property "
                            + ", ".join(f"${{{p}}}" for p in unresolved_props)
                            + " is not defined in <properties> of this pom.xml (may come from a parent POM or profile)."
                        ),
                        issue_type="Unresolved / Inherited Version",
                    )
                )
            elif resolved_ver != raw_version:
                version_constraint = f"{resolved_ver} ({raw_version})"
            else:
                version_constraint = raw_version
        elif mgmt_entry and mgmt_entry[0]:
            mgmt_raw_ver = mgmt_entry[0]
            mgmt_resolved, unresolved_props = _resolve_pom_properties(mgmt_raw_ver, properties)
            if unresolved_props:
                version_constraint = f"Unresolved via dependencyManagement ({mgmt_raw_ver})"
                issues.append(
                    ParseIssue(
                        source_file=source_file,
                        ecosystem="Java",
                        line_number=None,
                        raw_text=f"{package_name} -> {mgmt_raw_ver}",
                        reason=(
                            "Version matched in <dependencyManagement>, but Maven property "
                            + ", ".join(f"${{{p}}}" for p in unresolved_props)
                            + " is not defined in this pom.xml."
                        ),
                        issue_type="Unresolved / Inherited Version",
                    )
                )
            elif mgmt_resolved != mgmt_raw_ver:
                version_constraint = f"{mgmt_resolved} (from dependencyManagement: {mgmt_raw_ver})"
            else:
                version_constraint = f"{mgmt_resolved} (from dependencyManagement)"
        else:
            version_constraint = "Unresolved (inherited / managed externally)"
            issues.append(
                ParseIssue(
                    source_file=source_file,
                    ecosystem="Java",
                    line_number=None,
                    raw_text=package_name,
                    reason=(
                        "Dependency omits <version> and has no matching entry in <dependencyManagement> "
                        "of this pom.xml (likely inherited from a parent POM or BOM)."
                    ),
                    issue_type="Unresolved / Inherited Version",
                )
            )

        # Preserve scope or check dependencyManagement scope fallback.
        if raw_scope:
            dep_scope = raw_scope
        elif mgmt_entry and mgmt_entry[1]:
            dep_scope = f"{mgmt_entry[1]} (from dependencyManagement)"
        else:
            dep_scope = "compile (default)"

        dependencies.append(
            DependencyRecord(
                package_name=package_name,
                ecosystem="Java",
                version_constraint=version_constraint,
                dependency_type=dep_scope,
                source_file=source_file,
                group_id=group_id,
                artifact_id=artifact_id,
            )
        )

    return dependencies, issues, None


# ---------------------------------------------------------------------------
# Unified extractor entry point
# ---------------------------------------------------------------------------


def extract_dependencies_from_files(
    discovered_files: list[DiscoveredFile],
) -> ExtractionResult:
    """
    Dispatch each discovered manifest file to the appropriate ecosystem parser.
    """
    result = ExtractionResult()
    processed_paths = {m.source_path.replace("\\", "/") for m in discovered_files}

    for manifest in discovered_files:
        lower_name = manifest.file_name.lower()

        if lower_name == "requirements.txt":
            deps, issues = parse_requirements_txt(
                manifest.content,
                manifest.source_path,
                processed_paths=processed_paths,
            )
            result.dependencies.extend(deps)
            result.parse_issues.extend(issues)
            if not deps:
                result.empty_valid_manifests.append(manifest.source_path)

        elif lower_name == "package.json":
            deps, issues, error_msg = parse_package_json(manifest.content, manifest.source_path)
            result.dependencies.extend(deps)
            result.parse_issues.extend(issues)
            if error_msg:
                result.errors.append(error_msg)
            elif not deps:
                result.empty_valid_manifests.append(manifest.source_path)

        elif lower_name == "pom.xml":
            deps, issues, error_msg = parse_pom_xml(manifest.content, manifest.source_path)
            result.dependencies.extend(deps)
            result.parse_issues.extend(issues)
            if error_msg:
                result.errors.append(error_msg)
            elif not deps:
                result.empty_valid_manifests.append(manifest.source_path)

        else:
            result.errors.append(
                f"No parser is registered for '{manifest.source_path}'."
            )

    return result
