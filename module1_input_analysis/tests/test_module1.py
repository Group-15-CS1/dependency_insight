"""
Automated test suite for DependencyInsight Module 1.

Covers:
- Python requirements.txt parsing (-r / --requirement directives, pip flags, invalid lines)
- JavaScript package.json parsing (dependencies, devDependencies, strict JSON validation)
- Java pom.xml parsing (explicit versions, ${property} resolution, dependencyManagement,
  unresolved/inherited versions, XXE/DTD blocking)
- Individual file uploads & nested multi-ecosystem ZIP uploads + ZIP security checks
- Streamlit UI rendering via AppTest without importing Pandas
"""

from __future__ import annotations

import io
from pathlib import Path
import sys
import unittest
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dependency_extractor import (
    extract_dependencies_from_files,
    parse_package_json,
    parse_pom_xml,
    parse_requirements_txt,
)
from input_module import (
    DiscoveredFile,
    process_individual_files,
    process_zip_upload,
)


class MemUploadedFile:
    """Simple in-memory stand-in for Streamlit's UploadedFile."""

    def __init__(self, name: str, data: bytes) -> None:
        self.name = name
        self._data = data

    def getvalue(self) -> bytes:
        return self._data


class TestPythonExtraction(unittest.TestCase):
    def test_valid_requirements_and_directives(self) -> None:
        content = """
        # Comment line
        flask==3.0.2
        requests>=2.31.0
        pydantic~=2.6.0
        uvicorn[standard]>=0.27.0,<0.30.0
        pywin32>=306; sys_platform == "win32"
        numpy

        -r base-requirements.txt
        -rinline.txt
        --requirement dev-requirements.txt
        --requirement=test-requirements.txt
        --index-url https://pypi.org/simple
        -e .
        this is invalid ===
        """
        deps, issues = parse_requirements_txt(content, "requirements.txt")

        self.assertEqual(
            [(d.package_name, d.version_constraint, d.dependency_type, d.source_file) for d in deps],
            [
                ("flask", "==3.0.2", "regular", "requirements.txt"),
                ("requests", ">=2.31.0", "regular", "requirements.txt"),
                ("pydantic", "~=2.6.0", "regular", "requirements.txt"),
                ("uvicorn", ">=0.27.0,<0.30.0", "regular", "requirements.txt"),
                ("pywin32", ">=306", "regular", "requirements.txt"),
                ("numpy", "Unspecified", "regular", "requirements.txt"),
            ],
        )

        unprocessed = [i for i in issues if i.issue_type == "Unprocessed Referenced File"]
        self.assertEqual(len(unprocessed), 4)
        self.assertTrue(all("NOT been processed" in i.reason for i in unprocessed))

        pip_flags = [i for i in issues if i.issue_type == "Unsupported Pip Directive"]
        self.assertEqual(len(pip_flags), 2)

        invalid = [i for i in issues if i.issue_type == "Invalid / Unsupported Entry"]
        self.assertEqual(len(invalid), 1)
        self.assertIn("this is invalid ===", invalid[0].raw_text)

    def test_referenced_file_present_in_processed_paths(self) -> None:
        content = "-r sub/requirements.txt\nrequests==2.31.0\n"
        deps, issues = parse_requirements_txt(
            content,
            "requirements.txt",
            processed_paths={"requirements.txt", "sub/requirements.txt"},
        )
        self.assertEqual(len(deps), 1)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].issue_type, "Referenced File Notice")

    def test_empty_valid_requirements_manifest(self) -> None:
        manifest = DiscoveredFile(
            file_name="requirements.txt",
            source_path="requirements.txt",
            ecosystem="Python",
            content="# Only comments\n\n",
            size_bytes=18,
        )
        res = extract_dependencies_from_files([manifest])
        self.assertEqual(res.total_count, 0)
        self.assertEqual(res.errors, [])
        self.assertEqual(res.empty_valid_manifests, ["requirements.txt"])


class TestJavaScriptExtraction(unittest.TestCase):
    def test_valid_package_json(self) -> None:
        content = """
        {
          "name": "demo-app",
          "dependencies": {
            "express": "^4.19.2",
            "axios": "~1.6.8"
          },
          "devDependencies": {
            "jest": "^29.7.0"
          }
        }
        """
        deps, issues, err = parse_package_json(content, "package.json")
        self.assertIsNone(err)
        self.assertEqual(issues, [])
        self.assertEqual(
            [(d.package_name, d.version_constraint, d.dependency_type) for d in deps],
            [
                ("express", "^4.19.2", "regular"),
                ("axios", "~1.6.8", "regular"),
                ("jest", "^29.7.0", "development"),
            ],
        )

    def test_invalid_json_and_nonstandard_constants_rejected(self) -> None:
        _, _, err_syntax = parse_package_json('{"dependencies": {"a": "1.0",}}', "package.json")
        self.assertIsNotNone(err_syntax)
        self.assertIn("Invalid JSON", err_syntax or "")

        _, _, err_nan = parse_package_json('{"dependencies": {"a": NaN}}', "package.json")
        self.assertIsNotNone(err_nan)
        self.assertIn("Invalid JSON", err_nan or "")

    def test_empty_valid_package_json(self) -> None:
        manifest = DiscoveredFile(
            file_name="package.json",
            source_path="package.json",
            ecosystem="JavaScript / Node.js",
            content='{"name": "empty-js-app", "version": "1.0.0"}',
            size_bytes=45,
        )
        res = extract_dependencies_from_files([manifest])
        self.assertEqual(res.total_count, 0)
        self.assertEqual(res.errors, [])
        self.assertEqual(res.empty_valid_manifests, ["package.json"])


class TestJavaExtraction(unittest.TestCase):
    def test_pom_properties_dependency_management_and_unresolved(self) -> None:
        pom = """<?xml version="1.0" encoding="UTF-8"?>
        <project xmlns="http://maven.apache.org/POM/4.0.0">
            <modelVersion>4.0.0</modelVersion>
            <groupId>com.example</groupId>
            <artifactId>demo</artifactId>
            <version>1.2.3</version>
            <properties>
                <spring.version>3.2.4</spring.version>
                <slf4j.version>2.0.12</slf4j.version>
            </properties>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>org.slf4j</groupId>
                        <artifactId>slf4j-api</artifactId>
                        <version>${slf4j.version}</version>
                        <scope>compile</scope>
                    </dependency>
                </dependencies>
            </dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-web</artifactId>
                    <version>${spring.version}</version>
                </dependency>
                <dependency>
                    <groupId>org.slf4j</groupId>
                    <artifactId>slf4j-api</artifactId>
                </dependency>
                <dependency>
                    <groupId>com.fasterxml.jackson.core</groupId>
                    <artifactId>jackson-databind</artifactId>
                    <scope>runtime</scope>
                </dependency>
                <dependency>
                    <groupId>org.example</groupId>
                    <artifactId>prop-missing</artifactId>
                    <version>${undefined.ver}</version>
                </dependency>
                <dependency>
                    <groupId>junit</groupId>
                    <artifactId>junit</artifactId>
                    <version>4.13.2</version>
                    <scope>test</scope>
                </dependency>
            </dependencies>
        </project>
        """
        deps, issues, err = parse_pom_xml(pom, "pom.xml")
        self.assertIsNone(err)
        self.assertEqual(len(deps), 5)

        by_pkg = {d.package_name: d for d in deps}
        self.assertEqual(
            by_pkg["org.springframework.boot:spring-boot-starter-web"].version_constraint,
            "3.2.4 (${spring.version})",
        )
        self.assertEqual(
            by_pkg["org.slf4j:slf4j-api"].version_constraint,
            "2.0.12 (from dependencyManagement: ${slf4j.version})",
        )
        self.assertEqual(
            by_pkg["org.slf4j:slf4j-api"].dependency_type,
            "compile (from dependencyManagement)",
        )
        self.assertEqual(
            by_pkg["com.fasterxml.jackson.core:jackson-databind"].version_constraint,
            "Unresolved (inherited / managed externally)",
        )
        self.assertEqual(
            by_pkg["com.fasterxml.jackson.core:jackson-databind"].dependency_type,
            "runtime",
        )
        self.assertEqual(
            by_pkg["org.example:prop-missing"].version_constraint,
            "Unresolved (${undefined.ver})",
        )
        self.assertEqual(by_pkg["junit:junit"].version_constraint, "4.13.2")
        self.assertEqual(by_pkg["junit:junit"].dependency_type, "test")

        unresolved_issues = [i for i in issues if i.issue_type == "Unresolved / Inherited Version"]
        self.assertEqual(len(unresolved_issues), 2)

    def test_unsafe_xml_blocked(self) -> None:
        xxe_pom = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project/>'
        deps, _, err = parse_pom_xml(xxe_pom, "pom.xml")
        self.assertEqual(deps, [])
        self.assertIsNotNone(err)
        self.assertIn("Blocked unsafe XML", err or "")


class TestUploadsAndStreamlitUI(unittest.TestCase):
    def test_individual_and_nested_zip_uploads(self) -> None:
        samples = PROJECT_ROOT / "sample_tests"

        # Individual multi-ecosystem upload
        ind_res = process_individual_files([
            MemUploadedFile("requirements.txt", (samples / "python_project/requirements.txt").read_bytes()),
            MemUploadedFile("package.json", (samples / "node_project/package.json").read_bytes()),
            MemUploadedFile("pom.xml", (samples / "java_project/pom.xml").read_bytes()),
        ])
        self.assertEqual(ind_res.errors, [])
        self.assertEqual(len(ind_res.discovered_files), 3)
        ind_ext = extract_dependencies_from_files(ind_res.discovered_files)
        self.assertEqual(ind_ext.total_count, 14)

        # Nested ZIP with multiple ecosystems + path traversal entry blocked
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("project/services/py/requirements.txt", "requests==2.31.0\n-r common.txt\n")
            zf.writestr("project/services/web/package.json", '{"dependencies": {"react": "^18.2.0"}}')
            zf.writestr("project/services/api/pom.xml", "<project><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies></project>")
            zf.writestr("../escape/requirements.txt", "evil==1.0.0")

        zip_res = process_zip_upload(MemUploadedFile("nested_multi.zip", zip_buf.getvalue()))
        self.assertEqual(len(zip_res.discovered_files), 3)
        self.assertTrue(any("Path traversal" in w for w in zip_res.warnings))

        zip_ext = extract_dependencies_from_files(zip_res.discovered_files)
        self.assertEqual(zip_ext.total_count, 3)
        self.assertEqual(zip_ext.count_by_ecosystem("Python"), 1)
        self.assertEqual(zip_ext.count_by_ecosystem("JavaScript / Node.js"), 1)
        self.assertEqual(zip_ext.count_by_ecosystem("Java"), 1)
        self.assertEqual(len(zip_ext.parse_issues), 1)
        self.assertEqual(zip_ext.parse_issues[0].issue_type, "Unprocessed Referenced File")

    def test_streamlit_apptest_without_pandas(self) -> None:
        from streamlit.testing.v1 import AppTest

        samples = PROJECT_ROOT / "sample_tests"
        zip_res = process_zip_upload(
            MemUploadedFile("4_multi_ecosystem_project.zip", (samples / "zips/4_multi_ecosystem_project.zip").read_bytes())
        )
        zip_ext = extract_dependencies_from_files(zip_res.discovered_files)

        at = AppTest.from_file(str(PROJECT_ROOT / "app.py"))
        at.session_state["input_result"] = zip_res
        at.session_state["extraction_result"] = zip_ext
        at.run()

        self.assertFalse(at.exception)
        self.assertEqual([m.value for m in at.metric], ["14", "6", "5", "3", "3"])
        self.assertNotIn("pandas", sys.modules)


if __name__ == "__main__":
    unittest.main()
