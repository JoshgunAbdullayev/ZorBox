"""
PE (Portable Executable) file analyzer

Expanded analysis covers:
  - Imports (suspicious API usage)
  - Exports
  - Section entropy
  - Compile timestamp
  - TLS callbacks
  - Overlay / appended data
  - Resource section entropy
  - Authenticode signature presence
"""
import os
import math
import struct
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

logger = logging.getLogger(__name__)


class PEAnalyzer:
    """PE file analysis"""
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Analyzes PE file using pefile"""
        result = {
            "threats": [],
            "analysis_details": {},
            "pe_info": {}
        }
        
        if not PEFILE_AVAILABLE:
            result["analysis_details"]["pe_analysis_error"] = "pefile library not installed"
            return result
            
        try:
            file_size = os.path.getsize(file_path)
            result["pe_info"]["file_size"] = file_size
            
            try:
                pe = pefile.PE(file_path)
            except pefile.PEFormatError as e:
                result["analysis_details"]["pe_analysis_error"] = f"Invalid PE format: {str(e)}"
                return result

            # ── Imports ──────────────────────────────────────────────
            imports = self._extract_imports(pe)
            if imports:
                result["pe_info"]["imports"] = imports[:20]
                suspicious_imports = self._check_suspicious_imports(imports)
                if suspicious_imports:
                    result["threats"].extend(suspicious_imports)

            # ── Exports ──────────────────────────────────────────────
            exports = self._extract_exports(pe)
            if exports:
                result["pe_info"]["exports"] = exports[:30]
                suspicious_exports = self._check_suspicious_exports(exports)
                if suspicious_exports:
                    result["threats"].extend(suspicious_exports)
                    
            # ── Sections ─────────────────────────────────────────────
            sections = self._analyze_sections(pe)
            if sections:
                result["pe_info"]["sections"] = sections
                high_entropy_sections = [s for s in sections if s.get("entropy", 0) > 7.0]
                if high_entropy_sections:
                    result["threats"].append("High entropy sections detected - possibly packed")
                    result["analysis_details"]["high_entropy_sections"] = high_entropy_sections
                    
            # ── Compile timestamp ────────────────────────────────────
            compile_time = self._get_compile_timestamp(pe)
            if compile_time:
                result["pe_info"]["compile_timestamp"] = compile_time

            # ── TLS callbacks ────────────────────────────────────────
            tls_info = self._check_tls_callbacks(pe)
            if tls_info:
                result["pe_info"]["tls_callbacks"] = tls_info
                if tls_info.get("callback_count", 0) > 0:
                    result["threats"].append(
                        f"TLS callbacks detected ({tls_info['callback_count']}) "
                        "- commonly used for anti-debug / unpacking"
                    )

            # ── Overlay / appended data ──────────────────────────────
            overlay = self._check_overlay(pe, file_size)
            if overlay:
                result["pe_info"]["overlay"] = overlay
                if overlay.get("size", 0) > 0:
                    pct = overlay["size"] / file_size * 100 if file_size else 0
                    if pct > 50:
                        result["threats"].append(
                            f"Large overlay data ({overlay['size']} bytes, "
                            f"{pct:.0f}% of file) — may contain hidden payload"
                        )
                    result["analysis_details"]["overlay_entropy"] = overlay.get("entropy")

            # ── Resource section entropy ─────────────────────────────
            rsrc = self._analyze_resources(pe)
            if rsrc:
                result["pe_info"]["resources"] = rsrc
                if rsrc.get("high_entropy_resources"):
                    result["threats"].append(
                        "High-entropy resources detected — may contain "
                        "encrypted payloads or packed data"
                    )

            # ── Authenticode signature ───────────────────────────────
            sig_info = self._check_authenticode(pe)
            result["pe_info"]["authenticode"] = sig_info
            if not sig_info.get("signed"):
                result["analysis_details"]["unsigned_binary"] = True
                # Not a threat by itself, but note it for scoring.

            pe.close()
            
        except Exception as e:
            result["analysis_details"]["pe_analysis_error"] = str(e)
            
        return result

    # ── Import / Export helpers ───────────────────────────────────────────

    def _extract_imports(self, pe: 'pefile.PE') -> List[str]:
        """Extracts import functions using pefile"""
        imports = []
        try:
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            imports.append(imp.name.decode('utf-8', errors='ignore'))
            return list(set(imports))
        except Exception:
            return []
    
    def _check_suspicious_imports(self, imports: List[str]) -> List[str]:
        """Checks for suspicious imports"""
        suspicious = []
        dangerous_imports = [
            'WriteProcessMemory', 'CreateRemoteThread', 'VirtualAlloc',
            'URLDownloadToFile', 'WinExec', 'ShellExecute', 'GetProcAddress',
            'LoadLibrary', 'RegSetValue', 'CreateService',
            'NtUnmapViewOfSection', 'QueueUserAPC', 'SetThreadContext',
            'NtWriteVirtualMemory', 'RtlCreateUserThread',
        ]
        for imp in imports:
            for dangerous in dangerous_imports:
                if dangerous.lower() in imp.lower():
                    suspicious.append(f"Suspicious import: {imp}")
                    break
        return suspicious

    def _extract_exports(self, pe: 'pefile.PE') -> List[str]:
        """Extracts exported function names."""
        exports: List[str] = []
        try:
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    name = exp.name.decode('utf-8', errors='ignore') if exp.name else f"ordinal_{exp.ordinal}"
                    exports.append(name)
        except Exception:
            pass
        return exports

    def _check_suspicious_exports(self, exports: List[str]) -> List[str]:
        """Flag well-known malicious export names (common in DLL side-loading)."""
        threats: List[str] = []
        sus_names = {
            'DllRegisterServer', 'DllUnregisterServer',
            'ServiceMain', 'StartServiceCtrlDispatcher',
            'ReflectiveLoader', 'rundll32_exec',
        }
        for name in exports:
            if name in sus_names:
                threats.append(f"Suspicious export: {name}")
        return threats

    # ── Sections ─────────────────────────────────────────────────────────

    def _analyze_sections(self, pe: 'pefile.PE') -> List[Dict[str, Any]]:
        """Section analysis using pefile"""
        sections = []
        try:
            for section in pe.sections:
                section_name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
                entropy = section.get_entropy()
                sections.append({
                    "name": section_name,
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": float(entropy),
                })
            return sections
        except Exception:
            return sections
    
    def _get_compile_timestamp(self, pe: 'pefile.PE') -> Optional[str]:
        """Extracts compile timestamp from PE header"""
        try:
            timestamp = pe.FILE_HEADER.TimeDateStamp
            if timestamp > 0:
                return datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            pass
        return None

    # ── TLS callbacks ────────────────────────────────────────────────────

    def _check_tls_callbacks(self, pe: 'pefile.PE') -> Optional[Dict[str, Any]]:
        """Detect TLS callback entries (anti-debug / unpacker technique)."""
        try:
            if not hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
                return None
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            callbacks: List[str] = []
            # Walk the callback array in the mapped image
            if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
                callback_rva = tls.AddressOfCallBacks - pe.OPTIONAL_HEADER.ImageBase
                idx = 0
                while True:
                    try:
                        cb_addr = pe.get_dword_from_data(
                            pe.get_data(callback_rva + idx * 4, 4), 0
                        )
                    except Exception:
                        break
                    if cb_addr == 0:
                        break
                    callbacks.append(hex(cb_addr))
                    idx += 1
                    if idx > 32:  # safety cap
                        break
            return {
                "has_tls": True,
                "callback_count": len(callbacks),
                "callback_addresses": callbacks[:10],
            }
        except Exception:
            return None

    # ── Overlay (appended data past last section) ────────────────────────

    def _check_overlay(self, pe: 'pefile.PE', file_size: int) -> Optional[Dict[str, Any]]:
        """Detect overlay data appended after PE sections."""
        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset is None or overlay_offset >= file_size:
                return {"has_overlay": False, "size": 0}
            overlay_size = file_size - overlay_offset
            # Read a sample to compute entropy
            entropy = 0.0
            try:
                with open(pe.__data__.__class__.__name__, 'rb'):
                    pass  # pe.__data__ is already loaded
            except Exception:
                pass
            # pe.__data__ contains the full file bytes
            overlay_data = pe.__data__[overlay_offset: overlay_offset + min(overlay_size, 1024 * 256)]
            entropy = self._byte_entropy(overlay_data)
            return {
                "has_overlay": True,
                "offset": overlay_offset,
                "size": overlay_size,
                "entropy": round(entropy, 4),
            }
        except Exception:
            return None

    # ── Resource section ─────────────────────────────────────────────────

    def _analyze_resources(self, pe: 'pefile.PE') -> Optional[Dict[str, Any]]:
        """Inspect the resource directory for high-entropy entries."""
        try:
            if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                return None
            entries: List[Dict[str, Any]] = []
            high_entropy = False
            for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                type_name = str(res_type.name or pefile.RESOURCE_TYPE.get(res_type.struct.Id, res_type.struct.Id))
                if not hasattr(res_type, 'directory'):
                    continue
                for res_id in res_type.directory.entries:
                    if not hasattr(res_id, 'directory'):
                        continue
                    for res_lang in res_id.directory.entries:
                        data_rva = res_lang.data.struct.OffsetToData
                        size = res_lang.data.struct.Size
                        try:
                            data = pe.get_data(data_rva, min(size, 256 * 1024))
                            ent = self._byte_entropy(data)
                        except Exception:
                            ent = 0.0
                        if ent > 7.0:
                            high_entropy = True
                        entries.append({
                            "type": type_name,
                            "size": size,
                            "entropy": round(ent, 4),
                        })
                        if len(entries) >= 30:
                            break
                    if len(entries) >= 30:
                        break
                if len(entries) >= 30:
                    break
            return {
                "count": len(entries),
                "entries": entries,
                "high_entropy_resources": high_entropy,
            }
        except Exception:
            return None

    # ── Authenticode ─────────────────────────────────────────────────────

    @staticmethod
    def _check_authenticode(pe: 'pefile.PE') -> Dict[str, Any]:
        """Check whether the PE has an Authenticode signature directory entry."""
        try:
            # IMAGE_DIRECTORY_ENTRY_SECURITY = 4
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if sec_dir.VirtualAddress != 0 and sec_dir.Size != 0:
                return {
                    "signed": True,
                    "signature_offset": sec_dir.VirtualAddress,
                    "signature_size": sec_dir.Size,
                }
        except (IndexError, AttributeError):
            pass
        return {"signed": False}

    # ── Utility ──────────────────────────────────────────────────────────

    @staticmethod
    def _byte_entropy(data: bytes) -> float:
        """Shannon entropy over raw bytes (0-8 scale)."""
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        length = len(data)
        entropy = 0.0
        for count in freq:
            if count:
                p = count / length
                entropy -= p * math.log2(p)
        return entropy
