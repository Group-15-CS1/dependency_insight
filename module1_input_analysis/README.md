# DependencyInsight — Module 1: Project Input and Dependency Extraction

**DependencyInsight** is an *AI-Assisted Software Supply Chain Security and Attack Impact Analysis Platform*.

> **Module 1 Scope Notice:**  
> This repository implements **Module 1 only** (Project Input and Dependency Extraction).  
> It accepts project ZIP archives or individual dependency manifest files, validates them safely, extracts declared dependencies across **Python**, **JavaScript / Node.js**, and **Java**, and presents the inventory in a Streamlit dashboard.  
> Vulnerability scanning (CVE/NVD/OSV), dependency graphs, AST source-code analysis, malicious package detection, and AI/LLM risk analysis belong to later modules. **Extracting dependencies does not mean vulnerabilities have been detected.**

---

## Folder Structure

```text
DependencyInsight/
├── app.py                     # Streamlit web dashboard (UI layer)
├── input_module.py            # File upload validation & safe in-memory ZIP inspection
├── dependency_extractor.py    # Parsers for requirements.txt, package.json, and pom.xml
├── requirements.txt           # Python packages required to run Module 1
├── README.md                  # Setup, execution, and testing instructions
└── sample_tests/              # Ready-to-use sample files & ZIPs for all 10 test cases
    ├── python_project/
    │   └── requirements.txt
    ├── node_project/
    │   └── package.json
    ├── java_project/
    │   └── pom.xml
    ├── no_manifests_project/
    │   └── main.py
    ├── invalid_json/
    │   └── package.json
    ├── invalid_xml/
    │   └── pom.xml
    └── zips/
        ├── 1_python_project.zip
        ├── 2_node_project.zip
        ├── 3_java_project.zip
        ├── 4_multi_ecosystem_project.zip
        ├── 5_no_manifests_project.zip
        └── corrupted.zip
```

---

## How Each File Works

1. **`input_module.py`**
   - Defines `SUPPORTED_MANIFESTS` (`requirements.txt`, `package.json`, `pom.xml`) and safety limits (`25 MB` upload limit, `100 MB` uncompressed ZIP limit, `5 MB` per manifest, `10,000` max ZIP entries).
   - `process_individual_files(...)` validates individually uploaded files, checks file names and sizes, decodes text safely, and returns `DiscoveredFile` objects.
   - `process_zip_upload(...)` inspects ZIP archives **strictly in memory** using Python's `zipfile` module (no files are ever extracted to disk or executed). It blocks path traversal entries (`../`, absolute paths, drive letters), ignores symlinks/directories/vendor folders (`__MACOSX`, `.git`, `node_modules`, `venv`, `.venv`), and handles corrupted or empty archives gracefully.

2. **`dependency_extractor.py`**
   - `parse_requirements_txt(...)`: Extracts Python package names and version constraints (`==`, `>=`, `~=`, compound ranges, extras, environment markers), ignores blank lines and `#` comments, and flags unparseable lines or pip options (`-r`, `--...`) in `ParseIssue` instead of silently accepting them.
   - `parse_package_json(...)`: Parses JSON safely and extracts `dependencies` (`regular`) and `devDependencies` (`development`). Invalid JSON is caught and reported cleanly with line/column details.
   - `parse_pom_xml(...)`: Blocks `<!DOCTYPE>` and `<!ENTITY>` declarations and uses `defusedxml` (when installed) to prevent XXE and XML bomb attacks. Extracts `<groupId>`, `<artifactId>`, `<version>` (including `${property}` resolution and missing versions), and `<scope>`.
   - `extract_dependencies_from_files(...)`: Routes each discovered manifest to the right parser and aggregates results into an `ExtractionResult`.

3. **`app.py`**
   - Provides the Streamlit cybersecurity dashboard (`DependencyInsight`).
   - Lets users choose between **ZIP Archive upload** and **Individual Dependency File(s) upload** (single or multiple files).
   - Runs analysis when **Analyze Project** is clicked and displays:
     - Uploaded project/file name and inspected file count
     - Detected programming ecosystems
     - Summary metrics (total dependencies, Python count, JavaScript count, Java count, manifest file count)
     - Discovered dependency manifest files
     - Filterable dependency table
     - Unparsed line warnings and friendly error messages (never raw Python tracebacks)

---

## Installation and Execution

### Prerequisites
- Python **3.10+** installed and added to PATH ([python.org/downloads](https://www.python.org/downloads/)).

### 1. Open a terminal inside `DependencyInsight/`
```powershell
cd D:\DependencyInsight
```

### 2. Create and activate a virtual environment (recommended)
On Windows PowerShell:
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
*(On macOS/Linux: `python3 -m venv venv && source venv/bin/activate`)*

### 3. Install required packages
```powershell
pip install -r requirements.txt
```

### 4. Run the Streamlit web application
```powershell
streamlit run app.py
```
Streamlit will print a local URL (typically `http://localhost:8501`) and open the dashboard in your web browser.

---

## Testing Guide (All 10 Scenarios)

Use the files provided in `sample_tests/` to verify every scenario:

| # | Test Scenario | What to Upload | Expected Result |
|---|---------------|----------------|-----------------|
| 1 | ZIP with Python `requirements.txt` | `sample_tests/zips/1_python_project.zip` | Detects **Python**; extracts 6 packages (`flask`, `requests`, `pydantic`, `uvicorn`, `pywin32`, `numpy`) and flags 2 unparseable/directive lines (`this is not a valid requirement line ===`, `-r base-requirements.txt`). |
| 2 | ZIP with JS `package.json` | `sample_tests/zips/2_node_project.zip` | Detects **JavaScript / Node.js**; extracts 3 `regular` (`express`, `axios`, `dotenv`) and 2 `development` (`jest`, `eslint`) dependencies. |
| 3 | ZIP with Java `pom.xml` | `sample_tests/zips/3_java_project.zip` | Detects **Java**; extracts 3 Maven dependencies (`spring-boot-starter-web` resolved via `${spring.version}`, `jackson-databind` with `Unspecified` version and `runtime` scope, `junit` with `test` scope). |
| 4 | ZIP with multiple manifests | `sample_tests/zips/4_multi_ecosystem_project.zip` | Detects all 3 ecosystems (**Python**, **JavaScript / Node.js**, **Java**), discovers 3 manifest files, and extracts 14 total dependencies. |
| 5 | ZIP with no supported manifests | `sample_tests/zips/5_no_manifests_project.zip` | Shows notice that no supported dependency files (`requirements.txt`, `package.json`, `pom.xml`) were found; displays 0 dependencies without crashing. |
| 6 | Individual `requirements.txt` | `sample_tests/python_project/requirements.txt` | Detects **Python**; extracts 6 dependencies and flags 2 unparsed lines. |
| 7 | Individual `package.json` | `sample_tests/node_project/package.json` | Detects **JavaScript / Node.js**; extracts 5 dependencies (`regular` + `development`). |
| 8 | Individual `pom.xml` | `sample_tests/java_project/pom.xml` | Detects **Java**; extracts 3 Maven dependencies and shows `groupId` / `artifactId` details. |
| 9 | Invalid or corrupted ZIP | `sample_tests/zips/corrupted.zip` | Displays a clear, user-friendly error stating the ZIP archive is not valid/readable, with no Python traceback. |
| 10 | Invalid JSON or XML | `sample_tests/invalid_json/package.json` and/or `sample_tests/invalid_xml/pom.xml` | Displays clear parsing error messages (with JSON line/column or XML parse error) without crashing. |

> **Tip:** You can also upload `requirements.txt`, `package.json`, and `pom.xml` together in **Upload Individual Dependency File(s)** mode to test multi-file individual uploads.
