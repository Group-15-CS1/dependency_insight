"""
app.py
------
Module 1 Frontend: Streamlit Web Application for DependencyInsight.

This file handles ONLY the user interface and connects to:
- input_module.py (upload validation and safe in-memory ZIP inspection)
- dependency_extractor.py (manifest parsing for Python, JavaScript, and Java)

Scope Notice (Module 1):
This module only accepts project inputs, discovers supported manifests,
and extracts dependency inventories. Vulnerability scanning, graph construction,
AST analysis, and AI risk analysis belong to later modules.
"""

from __future__ import annotations

import html
import streamlit as st

from dependency_extractor import (
    ExtractionResult,
    extract_dependencies_from_files,
)
from input_module import (
    InputProcessingResult,
    MAX_UPLOAD_SIZE_BYTES,
    process_individual_files,
    process_zip_upload,
)


# ---------------------------------------------------------------------------
# Page configuration and cybersecurity dashboard styling
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="DependencyInsight | Supply Chain Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


def _inject_custom_css() -> None:
    """Apply clean, responsive security-dashboard CSS styling."""
    st.markdown(
        """
        <style>
            .block-container {
                padding-top: 1.8rem;
                padding-bottom: 2.5rem;
                max-width: 1200px;
            }
            .di-hero {
                background: linear-gradient(135deg, #0b132b 0%, #1c2541 60%, #16324f 100%);
                border: 1px solid #2b4c7e;
                border-left: 6px solid #38bdf8;
                border-radius: 12px;
                padding: 1.5rem 1.8rem;
                margin-bottom: 1.25rem;
                color: #f8fafc;
                box-shadow: 0 6px 20px rgba(11, 19, 43, 0.18);
            }
            .di-hero-badge {
                display: inline-block;
                background: rgba(56, 189, 248, 0.16);
                color: #7dd3fc;
                border: 1px solid rgba(56, 189, 248, 0.45);
                font-size: 0.78rem;
                font-weight: 600;
                letter-spacing: 0.04em;
                text-transform: uppercase;
                padding: 0.25rem 0.65rem;
                border-radius: 999px;
                margin-bottom: 0.65rem;
            }
            .di-hero h1 {
                margin: 0;
                font-size: 2.1rem;
                font-weight: 700;
                color: #ffffff;
                line-height: 1.2;
            }
            .di-hero p {
                margin: 0.45rem 0 0 0;
                font-size: 1.02rem;
                color: #cbd5e1;
            }
            .di-scope-note {
                background-color: rgba(14, 165, 233, 0.08);
                border: 1px solid rgba(14, 165, 233, 0.3);
                border-radius: 8px;
                padding: 0.75rem 1rem;
                font-size: 0.9rem;
                margin-bottom: 1.25rem;
            }
            .di-eco-badge {
                display: inline-block;
                padding: 0.35rem 0.85rem;
                border-radius: 999px;
                font-size: 0.88rem;
                font-weight: 600;
                margin-right: 0.5rem;
                margin-bottom: 0.4rem;
            }
            .di-eco-python {
                background: #1e3a5f;
                color: #93c5fd;
                border: 1px solid #3b82f6;
            }
            .di-eco-js {
                background: #3f3112;
                color: #fde047;
                border: 1px solid #eab308;
            }
            .di-eco-java {
                background: #3f1d1d;
                color: #fca5a5;
                border: 1px solid #ef4444;
            }
            .di-eco-none {
                background: #1e293b;
                color: #94a3b8;
                border: 1px solid #475569;
            }
            .di-section-title {
                font-size: 1.15rem;
                font-weight: 700;
                margin-top: 0.75rem;
                margin-bottom: 0.5rem;
            }
            .di-table-wrap {
                border: 1px solid rgba(148, 163, 184, 0.35);
                border-radius: 10px;
                overflow-x: auto;
                margin-top: 0.35rem;
                margin-bottom: 1rem;
            }
            table.di-table {
                width: 100%;
                border-collapse: collapse;
                font-size: 0.92rem;
                text-align: left;
            }
            table.di-table thead th {
                background: rgba(56, 189, 248, 0.12);
                font-weight: 600;
                padding: 0.65rem 0.85rem;
                border-bottom: 1px solid rgba(148, 163, 184, 0.35);
                white-space: nowrap;
            }
            table.di-table tbody td {
                padding: 0.58rem 0.85rem;
                border-bottom: 1px solid rgba(148, 163, 184, 0.2);
                vertical-align: top;
                word-break: break-word;
            }
            table.di-table tbody tr:last-child td {
                border-bottom: none;
            }
            table.di-table tbody tr:hover {
                background: rgba(56, 189, 248, 0.06);
            }
            code.di-code {
                background: rgba(148, 163, 184, 0.16);
                padding: 0.12rem 0.38rem;
                border-radius: 4px;
                font-size: 0.85rem;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _format_bytes(size_bytes: int) -> str:
    """Format file size in bytes into a readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def _render_header() -> None:
    """Render the DependencyInsight cybersecurity dashboard header."""
    st.markdown(
        """
        <div class="di-hero">
            <div class="di-hero-badge">Module 1 &bull; Project Input &amp; Dependency Extraction</div>
            <h1>🛡️ DependencyInsight</h1>
            <p>AI-Assisted Software Supply Chain Security and Attack Impact Analysis Platform</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="di-scope-note">
            <strong>Module 1 Scope:</strong> This stage safely inspects uploaded project archives or
            manifest files and extracts package dependencies across <strong>Python</strong>
            (<code>requirements.txt</code>), <strong>JavaScript / Node.js</strong>
            (<code>package.json</code>), and <strong>Java</strong> (<code>pom.xml</code>).
            <em>Extracting dependencies does not perform vulnerability scanning, CVE matching,
            or risk analysis (handled in later modules).</em>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_ecosystem_badges(ecosystems: list[str]) -> None:
    """Display detected programming ecosystems as styled pills."""
    if not ecosystems:
        st.markdown(
            '<span class="di-eco-badge di-eco-none">No Supported Ecosystems Detected</span>',
            unsafe_allow_html=True,
        )
        return

    badge_classes = {
        "Python": ("🐍 Python", "di-eco-python"),
        "JavaScript / Node.js": ("🟨 JavaScript / Node.js", "di-eco-js"),
        "Java": ("☕ Java", "di-eco-java"),
    }

    html_parts: list[str] = []
    for eco in ecosystems:
        label, css_class = badge_classes.get(eco, (html.escape(eco), "di-eco-none"))
        html_parts.append(f'<span class="di-eco-badge {css_class}">{label}</span>')

    st.markdown("".join(html_parts), unsafe_allow_html=True)


def _render_html_table(
    headers: list[str],
    rows: list[list[str]],
    code_columns: set[int] | None = None,
) -> None:
    """
    Render a clean, responsive table via st.markdown() without importing Pandas.

    All cell values and headers are HTML-escaped to prevent XSS from uploaded files.
    """
    code_cols = code_columns or set()
    header_html = "".join(f"<th>{html.escape(h)}</th>" for h in headers)

    body_rows: list[str] = []
    for row in rows:
        cells: list[str] = []
        for idx, value in enumerate(row):
            escaped = html.escape(str(value))
            if idx in code_cols:
                cells.append(f'<td><code class="di-code">{escaped}</code></td>')
            else:
                cells.append(f"<td>{escaped}</td>")
        body_rows.append(f"<tr>{''.join(cells)}</tr>")

    table_html = (
        '<div class="di-table-wrap">'
        '<table class="di-table">'
        f"<thead><tr>{header_html}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table>"
        "</div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def _render_analysis_results(
    input_result: InputProcessingResult,
    extraction_result: ExtractionResult,
) -> None:
    """Render project metadata, summary metrics, discovered files, and dependency table."""
    st.divider()
    st.subheader("📊 Analysis Overview")

    # 1. Show errors and security/validation warnings clearly without stack traces.
    for err in input_result.errors:
        st.error(f"Input Error: {err}")

    for err in extraction_result.errors:
        st.error(f"Parsing Error: {err}")

    for warn in input_result.warnings:
        st.warning(f"Notice: {warn}")

    # 2. Uploaded project / file name & detected programming ecosystems.
    info_col1, info_col2 = st.columns([1.3, 1])

    with info_col1:
        st.markdown("**📁 Uploaded Project / File**")
        st.info(
            f"**Source:** `{input_result.source_label}`  \n"
            f"**Input Method:** {input_result.input_mode}  \n"
            f"**Files Inspected:** {input_result.total_files_scanned}"
        )

    with info_col2:
        st.markdown("**🌐 Detected Programming Ecosystems**")
        detected_ecosystems: list[str] = []
        for manifest in input_result.discovered_files:
            if manifest.ecosystem not in detected_ecosystems:
                detected_ecosystems.append(manifest.ecosystem)
        _render_ecosystem_badges(detected_ecosystems)

    # 3. Summary metrics (5 requested counts).
    st.markdown("### 📈 Dependency Summary")
    python_count = extraction_result.count_by_ecosystem("Python")
    js_count = extraction_result.count_by_ecosystem("JavaScript / Node.js")
    java_count = extraction_result.count_by_ecosystem("Java")
    files_count = len(input_result.discovered_files)

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total Dependencies", extraction_result.total_count)
    m2.metric("Python Packages", python_count)
    m3.metric("JavaScript Packages", js_count)
    m4.metric("Java Packages", java_count)
    m5.metric("Manifest Files", files_count)

    # 4. Discovered dependency files list.
    st.markdown("### 📄 Discovered Dependency Files")
    if input_result.discovered_files:
        manifest_rows = [
            [
                f.source_path,
                f.file_name,
                f.ecosystem,
                _format_bytes(f.size_bytes),
            ]
            for f in input_result.discovered_files
        ]
        _render_html_table(
            headers=["Manifest Path", "File Name", "Ecosystem", "File Size"],
            rows=manifest_rows,
            code_columns={0},
        )
    else:
        st.info("No supported dependency manifest files were discovered.")

    # 5. Extracted dependency table.
    st.markdown("### 📦 Extracted Dependencies")
    if extraction_result.dependencies:
        available_ecosystems = ["All"] + sorted(
            {dep.ecosystem for dep in extraction_result.dependencies}
        )
        filter_col1, filter_col2 = st.columns([1, 2])
        with filter_col1:
            selected_eco = st.selectbox(
                "Filter by Ecosystem",
                options=available_ecosystems,
                index=0,
            )
        with filter_col2:
            search_query = st.text_input(
                "Search Package Name",
                placeholder="Type a package name (e.g., requests, express, junit)...",
            ).strip().lower()

        filtered_deps = [
            dep
            for dep in extraction_result.dependencies
            if (selected_eco == "All" or dep.ecosystem == selected_eco)
            and (not search_query or search_query in dep.package_name.lower())
        ]

        if filtered_deps:
            table_rows = [
                [
                    dep.package_name,
                    dep.ecosystem,
                    dep.version_constraint,
                    dep.dependency_type,
                    dep.source_file,
                ]
                for dep in filtered_deps
            ]
            _render_html_table(
                headers=[
                    "Package Name",
                    "Ecosystem",
                    "Version / Constraint",
                    "Dependency Type / Scope",
                    "Source Dependency File",
                ],
                rows=table_rows,
                code_columns={0, 2, 4},
            )
        else:
            st.info("No dependencies match the current filter criteria.")

        # If Java Maven dependencies were extracted, also show groupId and artifactId explicitly.
        java_deps = [d for d in filtered_deps if d.ecosystem == "Java"]
        if java_deps:
            with st.expander("☕ View Java Maven Coordinates (groupId & artifactId)"):
                java_rows = [
                    [
                        d.group_id or "Unspecified",
                        d.artifact_id,
                        d.version_constraint,
                        d.dependency_type,
                        d.source_file,
                    ]
                    for d in java_deps
                ]
                _render_html_table(
                    headers=["groupId", "artifactId", "Version", "Scope", "Source File"],
                    rows=java_rows,
                    code_columns={0, 1, 2, 4},
                )

    if extraction_result.empty_valid_manifests:
        empty_list = ", ".join(f"`{path}`" for path in extraction_result.empty_valid_manifests)
        st.info(f"Valid manifest(s) containing zero dependencies: {empty_list}")

    # 6. Parsing notices (unprocessed referenced files, unresolved versions, unsupported/invalid entries).
    if extraction_result.parse_issues:
        st.markdown("### ⚠️ Parsing & Resolution Notices")
        st.warning(
            f"{len(extraction_result.parse_issues)} notice(s) reported across discovered manifests "
            "(pip directives/unprocessed includes, unresolved/inherited versions, or invalid entries)."
        )
        issue_rows = [
            [
                issue.issue_type,
                issue.source_file,
                issue.ecosystem,
                str(issue.line_number) if issue.line_number is not None else "-",
                issue.raw_text,
                issue.reason,
            ]
            for issue in extraction_result.parse_issues
        ]
        _render_html_table(
            headers=["Category", "Source File", "Ecosystem", "Line", "Raw Content", "Details"],
            rows=issue_rows,
            code_columns={1, 4},
        )


# ---------------------------------------------------------------------------
# Main application flow
# ---------------------------------------------------------------------------


def main() -> None:
    """Entry point for the DependencyInsight Module 1 Streamlit dashboard."""
    _inject_custom_css()
    _render_header()

    # Keep last analysis results in session_state so filter controls don't clear the view.
    if "input_result" not in st.session_state:
        st.session_state["input_result"] = None
    if "extraction_result" not in st.session_state:
        st.session_state["extraction_result"] = None

    st.subheader("📤 Project Upload")

    upload_mode = st.radio(
        "Select how you want to provide your project:",
        options=[
            "Upload Project as ZIP Archive (.zip)",
            "Upload Individual Dependency File(s)",
        ],
        horizontal=True,
    )

    max_mb = MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
    uploaded_zip = None
    uploaded_files = None

    if upload_mode == "Upload Project as ZIP Archive (.zip)":
        uploaded_zip = st.file_uploader(
            "Choose a project ZIP archive",
            type=["zip"],
            accept_multiple_files=False,
            help=(
                f"Maximum archive size: {max_mb} MB. Archives are inspected safely in memory "
                "without extracting files or running scripts."
            ),
        )
        st.caption(
            "Supported manifests inside ZIP (including nested folders): "
            "`requirements.txt` (Python), `package.json` (JavaScript / Node.js), `pom.xml` (Java)."
        )
    else:
        uploaded_files = st.file_uploader(
            "Choose one or more supported dependency files",
            type=["txt", "json", "xml"],
            accept_multiple_files=True,
            help="Upload requirements.txt, package.json, and/or pom.xml directly.",
        )
        st.caption(
            "Accepted filenames: `requirements.txt`, `package.json`, `pom.xml`. "
            "You can select multiple files at once."
        )

    analyze_clicked = st.button("Analyze Project", type="primary")

    if analyze_clicked:
        with st.spinner("Safely inspecting files and extracting dependencies..."):
            try:
                if upload_mode == "Upload Project as ZIP Archive (.zip)":
                    input_res = process_zip_upload(uploaded_zip)
                else:
                    input_res = process_individual_files(uploaded_files or [])

                extraction_res = extract_dependencies_from_files(input_res.discovered_files)

                st.session_state["input_result"] = input_res
                st.session_state["extraction_result"] = extraction_res
            except Exception:
                # Never expose raw Python tracebacks to users.
                st.session_state["input_result"] = None
                st.session_state["extraction_result"] = None
                st.error(
                    "An unexpected error occurred while analyzing the uploaded input. "
                    "Please verify that your files are valid and try again."
                )

    if (
        st.session_state["input_result"] is not None
        and st.session_state["extraction_result"] is not None
    ):
        _render_analysis_results(
            st.session_state["input_result"],
            st.session_state["extraction_result"],
        )


if __name__ == "__main__":
    main()
