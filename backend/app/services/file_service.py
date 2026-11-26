"""
File service - handles file operations and storage
"""
import logging
import uuid
from typing import Optional
from pathlib import Path

import magic  # python-magic — libmagic bindings for content-type detection

from app.config import settings
from app.core.security import secure_file_write, secure_file_read_for_analysis
from app.core.exceptions import FileValidationError, StorageError

logger = logging.getLogger(__name__)

# ── Magic-byte → allowed MIME prefixes by extension ──────────────────────────
# Maps each supported extension to the set of MIME types (or prefixes) that
# are considered valid for that extension.  If a file's detected MIME does
# not match any entry the upload is rejected, preventing extension-bypass
# attacks (e.g. uploading a PE executable renamed to .txt).
_EXTENSION_ALLOWED_MIMES: dict[str, set[str]] = {
    # Executables / binaries
    ".exe":  {"application/x-dosexec", "application/x-executable", "application/x-msdownload", "application/x-msi"},
    ".dll":  {"application/x-dosexec", "application/x-executable", "application/x-msdownload"},
    ".scr":  {"application/x-dosexec", "application/x-executable", "application/x-msdownload"},
    ".elf":  {"application/x-executable", "application/x-elf", "application/x-sharedlib", "application/x-pie-executable"},
    ".bin":  {"application/octet-stream", "application/x-executable"},
    # Scripts (typically detected as text)
    ".bat":  {"text/"},
    ".cmd":  {"text/"},
    ".ps1":  {"text/"},
    ".vbs":  {"text/"},
    ".js":   {"text/", "application/javascript", "application/x-javascript"},
    ".py":   {"text/"},
    # Archives
    ".zip":  {"application/zip", "application/x-zip"},
    ".rar":  {"application/x-rar", "application/vnd.rar"},
    ".7z":   {"application/x-7z-compressed"},
    ".iso":  {"application/x-iso9660-image", "application/octet-stream"},
    ".img":  {"application/octet-stream", "application/x-raw-disk-image"},
    # Documents
    ".pdf":  {"application/pdf"},
    ".doc":  {"application/msword", "application/x-ole-storage", "application/vnd.ms-office"},
    ".docx": {"application/vnd.openxmlformats", "application/zip"},
    ".xls":  {"application/vnd.ms-excel", "application/x-ole-storage", "application/vnd.ms-office"},
    ".xlsx": {"application/vnd.openxmlformats", "application/zip"},
    ".ppt":  {"application/vnd.ms-powerpoint", "application/x-ole-storage", "application/vnd.ms-office"},
    ".pptx": {"application/vnd.openxmlformats", "application/zip"},
    # Mobile / Java
    ".jar":  {"application/java-archive", "application/zip"},
    ".apk":  {"application/vnd.android.package-archive", "application/zip"},
}


class FileService:
    """Service for file operations"""

    def __init__(self):
        self._magic = magic.Magic(mime=True)  # reusable libmagic handle

    def validate_file(self, filename: str, file_size: int, content: bytes) -> None:
        """Validate uploaded file (extension + size + magic-byte content type)."""
        if not filename:
            raise FileValidationError("Filename is required")

        file_extension = Path(filename).suffix.lower()
        if file_extension not in settings.SUPPORTED_EXTENSIONS:
            raise FileValidationError(f"Unsupported file type: {file_extension}")

        if file_size > settings.MAX_FILE_SIZE:
            raise FileValidationError(
                f"File size exceeds maximum allowed size of {settings.MAX_FILE_SIZE / (1024*1024):.1f} MB"
            )

        if len(content) > settings.MAX_FILE_SIZE:
            raise FileValidationError("File content size exceeds maximum allowed size")

        # ── Magic-byte validation ────────────────────────────────────────────
        detected_mime = self._magic.from_buffer(content[:8192])  # first 8 KB
        allowed = _EXTENSION_ALLOWED_MIMES.get(file_extension)

        if allowed is not None:
            # Check if the detected MIME matches any allowed entry.
            # Entries ending with "/" are treated as prefix matches
            # (e.g. "text/" matches "text/plain", "text/x-shellscript", …).
            match = any(
                detected_mime.startswith(m) if m.endswith("/") else detected_mime == m
                for m in allowed
            )
            if not match:
                logger.warning(
                    f"Magic-byte mismatch: file '{filename}' has extension "
                    f"'{file_extension}' but detected MIME is '{detected_mime}'"
                )
                raise FileValidationError(
                    f"File content does not match extension '{file_extension}'. "
                    f"Detected type: {detected_mime}"
                )
        else:
            # Extension is supported but has no MIME rule — allow with a
            # warning (fail-open for exotic types).
            logger.info(
                f"No magic-byte rule for '{file_extension}'; "
                f"detected MIME '{detected_mime}' — allowing upload."
            )
    
    def generate_file_id(self) -> str:
        """Generate unique file ID"""
        return str(uuid.uuid4())
    
    def get_storage_path(self, file_id: str, filename: str) -> Path:
        """Get storage path for file"""
        safe_name = filename.replace("/", "_").replace("\\", "_")
        filename = f"{file_id}_{safe_name}"
        return settings.SAMPLE_STORAGE_DIR / filename
    
    def save_file(self, file_path: Path, content: bytes, verbose: bool = False) -> None:
        """Save file to storage"""
        try:
            secure_file_write(file_path, content, verbose=verbose)
        except Exception as e:
            raise StorageError(f"Failed to save file: {str(e)}")
    
    def prepare_file_for_analysis(self, file_path: Path) -> str:
        """Prepare file for analysis (grant read permissions)"""
        try:
            return secure_file_read_for_analysis(file_path)
        except Exception as e:
            raise StorageError(f"Failed to prepare file for analysis: {str(e)}")

