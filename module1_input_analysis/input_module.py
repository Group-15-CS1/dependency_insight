"""
input_module.py
---------------
Module 1 (Part A): Project Input and Safe ZIP Inspection for DependencyInsight.

Responsibilities:
1. Validate uploaded individual dependency files (requirements.txt, package.json, pom.xml).
2. Safely inspect uploaded ZIP archives completely in memory (no disk extraction).
3. Protect against ZIP path traversal attacks (e.g., ../), symlinks, and oversized files.
4. Discover supported dependency manifest files, including inside nested folders.
5. Return structured results with clear, beginner-friendly error and warning messages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import io
from pathlib import PurePosixPath
import stat
import zipfile
import zlib
from typing import Iterable, Protocol


# ---------------------------------------------------------------------------
# Configuration constants and security limits
# ---------------------------------------------------------------------------

# Mapping from lowercase manifest filename to its programming ecosystem.
SUPPORTED_MANIFESTS: dict[str, str] = {
    "requirements.txt": "Python",
    "package.json": "JavaScript / Node.js",
    "pom.xml": "Java",
}

# Reasonable safety limits to protect the server from oversized uploads or ZIP bombs.
MAX_UPLOAD_SIZE_BYTES: int = 25 * 1024 * 1024       # 25 MB max per uploaded file / ZIP
MAX_MANIFEST_FILE_BYTES: int = 5 * 1024 * 1024      # 5 MB max per dependency file
MAX_UNCOMPRESSED_ZIP_BYTES: int = 100 * 1024 * 1024  # 100 MB max total uncompressed size
MAX_ZIP_ENTRIES: int = 10_000                       # Maximum entries inspected in a ZIP

# Common non-project or third-party vendor directories to skip inside ZIP archives
# so we analyze the user's project manifests rather than installed library folders.
IGNORED_DIR_NAMES: set[str] = {
    "__macosx",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
}


class UploadedFileLike(Protocol):
    """Minimal protocol matching Streamlit's UploadedFile (and simple test objects)."""

    name: str

    def getvalue(self) -> bytes:
        ...


@dataclass
class DiscoveredFile:
    """Represents a single supported dependency manifest discovered from user input."""

    file_name: str
    source_path: str
    ecosystem: str
    content: str
    size_bytes: int


@dataclass
class InputProcessingResult:
    """Structured output produced by input_module for downstream extraction."""

    source_label: str
    input_mode: str
    discovered_files: list[DiscoveredFile] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    total_files_scanned: int = 0


# ---------------------------------------------------------------------------
# Internal validation and decoding helpers
# ---------------------------------------------------------------------------


def _format_size(num_bytes: int) -> str:
    """Convert a byte count into a human-readable string (e.g., 1.50 MB)."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _is_safe_zip_entry_path(entry_name: str) -> tuple[bool, str]:
    """
    Validate a ZIP member path against path traversal and unsafe path patterns.

    Returns:
        (True, "") if the path is safe, otherwise (False, reason).
    """
    if not entry_name or "\x00" in entry_name:
        return False, "Empty path or null byte detected."

    # Normalize backslashes to forward slashes so Windows-style traversal (..\) is caught too.
    normalized = entry_name.replace("\\", "/")

    # Reject absolute paths (starting with '/' or Windows drive letters like 'C:').
    if normalized.startswith("/"):
        return False, "Absolute path inside ZIP is not allowed."
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return False, "Drive-letter path inside ZIP is not allowed."

    # Reject any '..' directory traversal component.
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return False, "Path traversal sequence ('..') detected."

    return True, ""


def _is_symlink_zip_entry(zip_info: zipfile.ZipInfo) -> bool:
    """Check whether a ZIP entry's Unix mode flags mark it as a symbolic link."""
    unix_mode = (zip_info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(unix_mode)


def _should_ignore_zip_path(entry_name: str) -> bool:
    """
    Return True for macOS metadata, hidden resource forks, or vendor/environment folders.
    """
    normalized = entry_name.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return True

    # Ignore macOS resource fork files such as '._package.json'.
    if parts[-1].startswith("._"):
        return True

    # Ignore entries located inside well-known metadata/vendor directories.
    return any(part.lower() in IGNORED_DIR_NAMES for part in parts[:-1])


def _decode_text_bytes(raw_bytes: bytes, file_label: str) -> tuple[str | None, str | None]:
    """
    Safely decode manifest bytes into text without executing anything.

    Returns:
        (decoded_text, None) on success, or (None, error_message) on failure.
    """
    if b"\x00" in raw_bytes:
        # Null bytes may appear in UTF-16 files; try UTF-16 only if BOM is present.
        if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                return raw_bytes.decode("utf-16"), None
            except UnicodeDecodeError:
                return None, f"'{file_label}' could not be decoded as valid UTF-16 text."
        return None, f"'{file_label}' appears to be a binary file rather than a text manifest."

    try:
        # utf-8-sig handles both standard UTF-8 and UTF-8 with BOM (common on Windows).
        return raw_bytes.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        try:
            # Fall back to latin-1 only if there are no null bytes; warn or return cleanly.
            return raw_bytes.decode("latin-1"), None
        except UnicodeDecodeError:
            return None, f"'{file_label}' is not valid text and could not be decoded."


# ---------------------------------------------------------------------------
# Public input processing functions
# ---------------------------------------------------------------------------


def process_individual_files(
    uploaded_files: Iterable[UploadedFileLike],
) -> InputProcessingResult:
    """
    Validate and read one or more individually uploaded dependency manifest files.

    Args:
        uploaded_files: Iterable of uploaded file objects (each with .name and .getvalue()).

    Returns:
        InputProcessingResult containing discovered manifests and any errors/warnings.
    """
    files_list = list(uploaded_files)
    if not files_list:
        return InputProcessingResult(
            source_label="No files provided",
            input_mode="Individual File(s)",
            errors=["Please upload at least one supported dependency file (requirements.txt, package.json, or pom.xml)."],
        )

    file_names = [f.name for f in files_list]
    result = InputProcessingResult(
        source_label=", ".join(file_names),
        input_mode="Individual File(s)",
    )

    seen_names: set[str] = set()

    for uploaded in files_list:
        result.total_files_scanned += 1
        base_name = PurePosixPath(uploaded.name.replace("\\", "/")).name
        lower_name = base_name.lower()

        if lower_name not in SUPPORTED_MANIFESTS:
            result.errors.append(
                f"Unsupported file '{uploaded.name}'. Only requirements.txt, package.json, and pom.xml are supported."
            )
            continue

        if uploaded.name in seen_names:
            result.warnings.append(
                f"Duplicate upload '{uploaded.name}' was skipped."
            )
            continue
        seen_names.add(uploaded.name)

        raw_bytes = uploaded.getvalue()
        size_bytes = len(raw_bytes)

        if size_bytes == 0:
            result.errors.append(f"Uploaded file '{uploaded.name}' is empty (0 bytes).")
            continue

        if size_bytes > MAX_MANIFEST_FILE_BYTES:
            result.errors.append(
                f"File '{uploaded.name}' ({_format_size(size_bytes)}) exceeds the "
                f"{_format_size(MAX_MANIFEST_FILE_BYTES)} limit for manifest files."
            )
            continue

        text_content, decode_error = _decode_text_bytes(raw_bytes, uploaded.name)
        if decode_error or text_content is None:
            result.errors.append(decode_error or f"Failed to read '{uploaded.name}'.")
            continue

        result.discovered_files.append(
            DiscoveredFile(
                file_name=base_name,
                source_path=base_name,
                ecosystem=SUPPORTED_MANIFESTS[lower_name],
                content=text_content,
                size_bytes=size_bytes,
            )
        )

    if not result.discovered_files and not result.errors:
        result.errors.append("No valid dependency files could be loaded.")

    return result


def process_zip_upload(uploaded_zip: UploadedFileLike | None) -> InputProcessingResult:
    """
    Safely inspect an uploaded ZIP archive in memory and extract supported manifests.

    Security protections:
    - Never writes or extracts archive files onto the server filesystem.
    - Blocks path traversal entries (e.g., '../', absolute paths, drive letters).
    - Ignores symbolic links and directories.
    - Enforces upload size, total uncompressed size, entry count, and per-file limits.
    - Gracefully handles corrupted, encrypted, or empty ZIP archives.
    """
    if uploaded_zip is None:
        return InputProcessingResult(
            source_label="No ZIP archive provided",
            input_mode="ZIP Archive",
            errors=["Please upload a ZIP archive of your software project."],
        )

    result = InputProcessingResult(
        source_label=uploaded_zip.name,
        input_mode="ZIP Archive",
    )

    if not uploaded_zip.name.lower().endswith(".zip"):
        result.errors.append(
            f"Invalid file type for '{uploaded_zip.name}'. Please upload a valid .zip archive."
        )
        return result

    raw_bytes = uploaded_zip.getvalue()
    if len(raw_bytes) == 0:
        result.errors.append(f"The uploaded ZIP file '{uploaded_zip.name}' is empty (0 bytes).")
        return result

    if len(raw_bytes) > MAX_UPLOAD_SIZE_BYTES:
        result.errors.append(
            f"ZIP archive '{uploaded_zip.name}' ({_format_size(len(raw_bytes))}) exceeds the "
            f"maximum allowed upload size of {_format_size(MAX_UPLOAD_SIZE_BYTES)}."
        )
        return result

    zip_buffer = io.BytesIO(raw_bytes)

    if not zipfile.is_zipfile(zip_buffer):
        result.errors.append(
            f"'{uploaded_zip.name}' is not a valid or readable ZIP archive (it may be corrupted or renamed)."
        )
        return result

    zip_buffer.seek(0)

    try:
        with zipfile.ZipFile(zip_buffer, mode="r") as archive:
            entries = archive.infolist()

            if not entries:
                result.errors.append(
                    f"The ZIP archive '{uploaded_zip.name}' is empty and contains no files."
                )
                return result

            if len(entries) > MAX_ZIP_ENTRIES:
                result.errors.append(
                    f"ZIP archive contains {len(entries)} entries, exceeding the safety limit of {MAX_ZIP_ENTRIES} entries."
                )
                return result

            total_declared_uncompressed = 0
            blocked_traversal_count = 0

            for info in entries:
                # 1. Path traversal / unsafe path check on every entry (files and dirs).
                is_safe, unsafe_reason = _is_safe_zip_entry_path(info.filename)
                if not is_safe:
                    blocked_traversal_count += 1
                    result.warnings.append(
                        f"Blocked unsafe ZIP entry '{info.filename}': {unsafe_reason}"
                    )
                    continue

                # 2. Ignore directories.
                if info.is_dir():
                    continue

                # 3. Ignore symbolic links to prevent symlink tricks.
                if _is_symlink_zip_entry(info):
                    result.warnings.append(
                        f"Ignored symbolic link entry '{info.filename}'."
                    )
                    continue

                # 4. Track declared uncompressed size against ZIP bomb limit.
                total_declared_uncompressed += max(0, info.file_size)
                if total_declared_uncompressed > MAX_UNCOMPRESSED_ZIP_BYTES:
                    result.errors.append(
                        f"ZIP archive exceeds the maximum allowed uncompressed size of "
                        f"{_format_size(MAX_UNCOMPRESSED_ZIP_BYTES)}."
                    )
                    result.discovered_files.clear()
                    return result

                result.total_files_scanned += 1

                # 5. Skip macOS metadata / vendor / virtual-env directories.
                if _should_ignore_zip_path(info.filename):
                    continue

                # 6. Check whether the file's basename is one of the 3 supported manifests.
                normalized_path = info.filename.replace("\\", "/").lstrip("/")
                base_name = PurePosixPath(normalized_path).name
                lower_name = base_name.lower()

                if lower_name not in SUPPORTED_MANIFESTS:
                    continue

                # 7. Enforce per-manifest uncompressed size before and during read.
                if info.file_size > MAX_MANIFEST_FILE_BYTES:
                    result.warnings.append(
                        f"Skipped '{normalized_path}' ({_format_size(info.file_size)}) because it exceeds "
                        f"the {_format_size(MAX_MANIFEST_FILE_BYTES)} manifest limit."
                    )
                    continue

                try:
                    with archive.open(info, mode="r") as member_file:
                        # Read 1 extra byte to catch spoofed ZIP header file_size values.
                        member_bytes = member_file.read(MAX_MANIFEST_FILE_BYTES + 1)
                except RuntimeError as exc:
                    # Common when a ZIP member is password-protected/encrypted.
                    result.warnings.append(
                        f"Could not read '{normalized_path}' from ZIP ({exc})."
                    )
                    continue
                except (zipfile.BadZipFile, zlib.error, EOFError):
                    result.errors.append(
                        f"'{uploaded_zip.name}' appears corrupted while reading '{normalized_path}'."
                    )
                    return result

                if len(member_bytes) > MAX_MANIFEST_FILE_BYTES:
                    result.warnings.append(
                        f"Skipped '{normalized_path}' because its actual size exceeds "
                        f"{_format_size(MAX_MANIFEST_FILE_BYTES)}."
                    )
                    continue

                if len(member_bytes) == 0:
                    result.warnings.append(
                        f"Discovered '{normalized_path}', but the file is empty (0 bytes)."
                    )
                    continue

                text_content, decode_error = _decode_text_bytes(member_bytes, normalized_path)
                if decode_error or text_content is None:
                    result.warnings.append(
                        decode_error or f"Could not decode '{normalized_path}'."
                    )
                    continue

                result.discovered_files.append(
                    DiscoveredFile(
                        file_name=base_name,
                        source_path=normalized_path,
                        ecosystem=SUPPORTED_MANIFESTS[lower_name],
                        content=text_content,
                        size_bytes=len(member_bytes),
                    )
                )

            if blocked_traversal_count > 0 and not result.discovered_files:
                result.errors.append(
                    "Unsafe ZIP entries were blocked and no valid dependency files were found."
                )

    except (zipfile.BadZipFile, zlib.error, EOFError, OSError):
        result.errors.append(
            f"Failed to inspect '{uploaded_zip.name}'. The ZIP archive appears invalid or corrupted."
        )
        return result

    if not result.discovered_files and not result.errors:
        result.warnings.append(
            "No supported dependency files (requirements.txt, package.json, pom.xml) "
            "were found inside the uploaded ZIP archive."
        )

    return result
