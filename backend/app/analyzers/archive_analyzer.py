"""
Archive analyzer for ZIP, RAR, and 7z files
"""
import os
import re
import zipfile
import logging
from typing import Optional, Dict, Any
from pathlib import Path

logger = logging.getLogger(__name__)

# ── Zip-bomb protection limits ───────────────────────────────────────────
MAX_DECOMPRESSED_SIZE = 500 * 1024 * 1024   # 500 MB total uncompressed
MAX_ENTRY_COUNT = 10_000                     # max files inside an archive
MAX_SINGLE_EXTRACT = 100 * 1024 * 1024       # 100 MB per extracted file


class SimpleArchiveAnalyzer:
    """Archive files analysis (ZIP, RAR, 7Z)"""
    
    def analyze_zip(self, file_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Analyzes ZIP file"""
        result = {"archive_contents": [], "encrypted": False, "error": None}
        try:
            with zipfile.ZipFile(file_path, 'r') as zip_ref:
                # ── Zip-bomb guard ───────────────────────────────────
                if len(zip_ref.filelist) > MAX_ENTRY_COUNT:
                    result["error"] = (
                        f"Zip bomb protection: archive has {len(zip_ref.filelist)} "
                        f"entries (limit {MAX_ENTRY_COUNT})"
                    )
                    return result

                total_size = sum(fi.file_size for fi in zip_ref.filelist)
                if total_size > MAX_DECOMPRESSED_SIZE:
                    result["error"] = (
                        f"Zip bomb protection: total decompressed size "
                        f"{total_size / 1024 / 1024:.0f} MB exceeds "
                        f"{MAX_DECOMPRESSED_SIZE / 1024 / 1024:.0f} MB limit"
                    )
                    return result
                # ─────────────────────────────────────────────────────

                for file_info in zip_ref.filelist:
                    file_data = {
                        "filename": file_info.filename,
                        "file_size": file_info.file_size,
                        "compressed_size": file_info.compress_size,
                        "is_encrypted": bool(file_info.flag_bits & 0x1)
                    }
                    result["archive_contents"].append(file_data)
                    if file_info.flag_bits & 0x1:
                        result["encrypted"] = True
        except RuntimeError as e:
            if "encrypted" in str(e):
                result["encrypted"] = True
                result["error"] = "Encrypted archive - password required"
            else:
                result["error"] = str(e)
        except Exception as e:
            result["error"] = f"ZIP analysis error: {str(e)}"
        return result
    
    def analyze_rar(self, file_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Analyzes RAR file and extracts files inside"""
        result = {"archive_contents": [], "encrypted": False, "error": None, "extracted_files": []}
        try:
            # Try to use rarfile library if available
            try:
                import rarfile
                with rarfile.RarFile(file_path, 'r') as rar_ref:
                    if rar_ref.needs_password():
                        result["encrypted"] = True
                        if not password:
                            result["error"] = "Encrypted RAR archive - password required"

                    # ── Zip-bomb guard ───────────────────────────────
                    info_list = rar_ref.infolist()
                    if len(info_list) > MAX_ENTRY_COUNT:
                        result["error"] = (
                            f"Zip bomb protection: archive has {len(info_list)} "
                            f"entries (limit {MAX_ENTRY_COUNT})"
                        )
                        return result

                    total_size = sum(fi.file_size for fi in info_list)
                    if total_size > MAX_DECOMPRESSED_SIZE:
                        result["error"] = (
                            f"Zip bomb protection: total decompressed size "
                            f"{total_size / 1024 / 1024:.0f} MB exceeds "
                            f"{MAX_DECOMPRESSED_SIZE / 1024 / 1024:.0f} MB limit"
                        )
                        return result
                    # ─────────────────────────────────────────────────
                        
                    for file_info in info_list:
                        file_data = {
                            "filename": file_info.filename,
                            "file_size": file_info.file_size,
                            "is_encrypted": file_info.needs_password()
                        }
                        result["archive_contents"].append(file_data)
                        
                        # Extract executable files for analysis (with size guard)
                        if file_info.filename.lower().endswith(('.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js')):
                            if file_info.file_size > MAX_SINGLE_EXTRACT:
                                logger.warning(
                                    "Skipping extraction of %s (%.1f MB > %.0f MB limit)",
                                    file_info.filename,
                                    file_info.file_size / 1024 / 1024,
                                    MAX_SINGLE_EXTRACT / 1024 / 1024,
                                )
                                continue
                            try:
                                extracted_content = rar_ref.read(file_info.filename, pwd=password)
                                result["extracted_files"].append({
                                    "filename": file_info.filename,
                                    "content": extracted_content,
                                    "size": len(extracted_content)
                                })
                            except Exception as e:
                                logger.warning(f"Could not extract {file_info.filename} from RAR: {e}")
                                
                    if any(f.get("is_encrypted") for f in result["archive_contents"]):
                        result["encrypted"] = True
            except ImportError:
                # Fallback: Try to parse RAR header manually to find file names
                with open(file_path, 'rb') as f:
                    content = f.read()
                    # Simple RAR header detection (RAR signature: 52 61 72 21 1A 07)
                    if b'Rar!' in content[:100]:
                        # Try to find file names in RAR structure (simplified)
                        exe_patterns = [
                            rb'\.exe[\x00-\x20]',
                            rb'\.dll[\x00-\x20]',
                            rb'\.scr[\x00-\x20]',
                            rb'\.bat[\x00-\x20]',
                            rb'\.ps1[\x00-\x20]',
                        ]
                        found_files = []
                        for pattern in exe_patterns:
                            matches = re.finditer(pattern, content)
                            for match in matches:
                                # Try to extract filename context
                                start = max(0, match.start() - 50)
                                end = min(len(content), match.end() + 10)
                                context = content[start:end]
                                # Try to find filename
                                try:
                                    text_part = context.decode('utf-8', errors='ignore')
                                    if any(ext in text_part.lower() for ext in ['.exe', '.dll', '.scr', '.bat', '.ps1']):
                                        found_files.append(text_part.strip('\x00'))
                                except:
                                    pass
                        if found_files:
                            result["archive_contents"] = [{"filename": f, "file_size": 0, "is_encrypted": False} for f in found_files[:10]]
                            result["error"] = "RAR file module (rarfile/unrar) not installed. Partial heuristic extraction only."
                        else:
                            result["error"] = "RAR file detected but missing rarfile library. Please extract and upload files individually for analysis."
                    else:
                        result["error"] = "File does not appear to be a valid RAR archive."
        except Exception as e:
            result["error"] = f"RAR analysis error: {str(e)}"
            logger.warning(f"RAR analysis failed: {e}")
        return result
    
    def analyze_7z(self, file_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        """Analysis of 7z file using py7zr"""
        result = {"archive_contents": [], "encrypted": False, "error": None, "extracted_files": []}
        try:
            import py7zr
            
            # Check if it's encrypted first
            is_encrypted = False
            try:
                with py7zr.SevenZipFile(file_path, 'r') as archive:
                    is_encrypted = archive.password_protected
            except py7zr.exceptions.Bad7zFile as e:
                # Some encrypted 7z files throw this when opened without password
                if "password" in str(e).lower() or password is None:
                    is_encrypted = True
            except py7zr.exceptions.PasswordRequired:
                is_encrypted = True
            
            result["encrypted"] = is_encrypted
            if is_encrypted and not password:
                result["error"] = "Encrypted 7z archive - password required"
                return result

            # Read contents
            with py7zr.SevenZipFile(file_path, 'r', password=password) as archive:
                entries = archive.list()

                # ── Zip-bomb guard ───────────────────────────────────
                if len(entries) > MAX_ENTRY_COUNT:
                    result["error"] = (
                        f"Zip bomb protection: archive has {len(entries)} "
                        f"entries (limit {MAX_ENTRY_COUNT})"
                    )
                    return result

                total_size = sum(getattr(fi, 'uncompressed', 0) or 0 for fi in entries)
                if total_size > MAX_DECOMPRESSED_SIZE:
                    result["error"] = (
                        f"Zip bomb protection: total decompressed size "
                        f"{total_size / 1024 / 1024:.0f} MB exceeds "
                        f"{MAX_DECOMPRESSED_SIZE / 1024 / 1024:.0f} MB limit"
                    )
                    return result
                # ─────────────────────────────────────────────────────

                for file_info in entries:
                    file_data = {
                        "filename": file_info.filename,
                        "file_size": file_info.uncompressed,
                        "compressed_size": file_info.compressed,
                        "is_encrypted": is_encrypted
                    }
                    result["archive_contents"].append(file_data)
                    
                # Extract executables (with per-file size guard)
                exe_targets = [
                    f.filename for f in entries
                    if f.filename.lower().endswith(('.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js'))
                    and (getattr(f, 'uncompressed', 0) or 0) <= MAX_SINGLE_EXTRACT
                ]
                
                if exe_targets:
                    extracted_dict = archive.read(targets=exe_targets)
                    for filename, bio in extracted_dict.items():
                        content = bio.read()
                        result["extracted_files"].append({
                            "filename": filename,
                            "content": content,
                            "size": len(content)
                        })

        except ImportError:
            result["error"] = "7z analysis requires the 'py7zr' library. Basic file analysis only."
        except py7zr.exceptions.PasswordRequired:
            result["encrypted"] = True
            result["error"] = "Incorrect password or password required for 7z archive"
        except Exception as e:
            result["error"] = f"7z analysis error: {str(e)}"
            logger.warning(f"7z analysis failed: {e}")
            
        return result
