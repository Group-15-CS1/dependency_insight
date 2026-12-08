
import re
import tomllib
from pathlib import Path


def parse_requirement(requirement):
    """
    Extract package name and version specification
    from a requirement string.
    """

    requirement = requirement.strip()

    # Ignore empty lines and comments
    if not requirement or requirement.startswith("#"):
        return None

    # Ignore pip options and external requirement references
    if requirement.startswith(("-", "git+", "http://", "https://")):
        return None

    # Remove inline comments
    requirement = requirement.split(" #", 1)[0].strip()

    # Extract package name and optional version specification
    match = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$",
        requirement
    )

    if not match:
        return None

    package_name = match.group(1)
    extras = match.group(2)
    version_specifier = match.group(3).strip()

    return {
        "name": package_name,
        "version": version_specifier or "*",
        "extras": extras.split(",") if extras else [],
        "ecosystem": "pypi",
        "dependency_type": "runtime",
        "direct": True
    }


def extract_from_requirements(file_path):
    """
    Extract dependencies from requirements.txt.
    """

    dependencies = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            dependency = parse_requirement(line)

            if dependency:
                dependency["source_file"] = str(file_path)
                dependencies.append(dependency)

    return dependencies


def extract_from_pyproject(file_path):
    """
    Extract dependencies from pyproject.toml.
    """

    dependencies = []

    with open(file_path, "rb") as file:
        data = tomllib.load(file)

    project = data.get("project", {})

    # Standard PEP 621 dependencies
    for requirement in project.get("dependencies", []):
        dependency = parse_requirement(requirement)

        if dependency:
            dependency["source_file"] = str(file_path)
            dependencies.append(dependency)

    # Optional dependencies
    optional_dependencies = project.get("optional-dependencies", {})

    for group, requirements in optional_dependencies.items():
        for requirement in requirements:
            dependency = parse_requirement(requirement)

            if dependency:
                dependency["dependency_type"] = "optional"
                dependency["group"] = group
                dependency["source_file"] = str(file_path)
                dependencies.append(dependency)

    return dependencies


def extract_python_dependencies(project_path):
    """
    Find and extract dependencies from supported
    Python manifest files in a project directory.
    """

    project_path = Path(project_path)

    dependencies = []

    for file_path in project_path.rglob("requirements.txt"):
        if any(
            part in {".git", ".venv", "venv", "node_modules"}
            for part in file_path.parts
        ):
            continue

        dependencies.extend(
            extract_from_requirements(file_path)
        )

    for file_path in project_path.rglob("pyproject.toml"):
        if any(
            part in {".git", ".venv", "venv", "node_modules"}
            for part in file_path.parts
        ):
            continue

        dependencies.extend(
            extract_from_pyproject(file_path)
        )

    return dependencies
