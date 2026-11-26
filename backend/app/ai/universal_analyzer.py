import os
import sys
import hashlib
import re
import tempfile
import subprocess
from pathlib import Path
import zipfile
import struct
import logging

# Optional dependencies with graceful fallback
try:
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    ANDROGUARD_AVAILABLE = True
except ImportError:
    ANDROGUARD_AVAILABLE = False

try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False

logger = logging.getLogger(__name__)

# File types already handled by dedicated analyzers in AnalysisService.
# UniversalMalwareAnalyzer skips these to avoid duplicate work.
_TYPES_HANDLED_BY_DEDICATED = frozenset([
    '.exe', '.dll',           # PEAnalyzer
    '.docx', '.doc', '.xls',  # OfficeAnalyzer
    '.xlsx', '.ppt', '.pptx',
    '.ps1',                   # EnhancedScriptAnalyzer
    '.js', '.vbs', '.bat', '.cmd',
    '.zip', '.rar', '.7z',    # SimpleArchiveAnalyzer
    '.pdf',                   # AnalysisService._analyze_pdf
])


class UniversalMalwareAnalyzer:
    """
    Supplementary malware analyzer for file types that lack a dedicated
    analyzer in the main pipeline.

    Covers: ELF, Python (.py), JAR, APK, TAR/GZ archives, and generic
    binary files.

    PE, Office, PDF, archives (ZIP/RAR/7z), and scripts (.ps1/.js/.vbs
    /.bat/.cmd) are intentionally **skipped** here because they are
    already handled by dedicated analyzers earlier in the pipeline.
    """

    def __init__(self):
        pass  # no heavy state to initialise

    def analyze_file(self, file_path):
        """Supplementary analysis for file types not covered elsewhere."""
        file_ext = Path(file_path).suffix.lower()

        analysis_result = {
            'file_info': self._get_file_info(file_path),
            'risk_score': 0,
            'threats_detected': [],
            'warnings': [],
            'analysis_details': {},
            'universal_analysis': True,
        }

        # Skip types that already have dedicated analyzers
        if file_ext in _TYPES_HANDLED_BY_DEDICATED:
            analysis_result['warnings'].append(
                f"Skipped by UniversalAnalyzer — {file_ext} is handled by a dedicated analyzer."
            )
            return analysis_result

        try:
            if file_ext == '.elf':
                analysis_result.update(self._analyze_elf(file_path))
            elif file_ext == '.py':
                analysis_result.update(self._analyze_python(file_path))
            elif file_ext == '.jar':
                analysis_result.update(self._analyze_jar(file_path))
            elif file_ext == '.apk':
                analysis_result.update(self._analyze_apk(file_path))
            elif file_ext in ('.tar', '.gz'):
                analysis_result.update(self._analyze_archive(file_path))
            else:
                analysis_result.update(self._analyze_generic(file_path))
        except Exception as e:
            logger.warning(f"Universal analysis error: {e}")
            analysis_result['warnings'].append(f"Analysis error: {str(e)}")

        analysis_result['risk_score'] = self._calculate_risk_score(analysis_result)
        return analysis_result

    # ── helpers ──────────────────────────────────────────────────────────

    def _get_file_info(self, file_path):
        """Basic file information"""
        try:
            stat = os.stat(file_path)
            return {
                'filename': Path(file_path).name,
                'size': stat.st_size,
                'md5': self._calculate_hash(file_path, 'md5'),
                'sha256': self._calculate_hash(file_path, 'sha256'),
                'extension': Path(file_path).suffix.lower(),
                'modified': stat.st_mtime,
            }
        except Exception as e:
            logger.error(f"Error getting file info: {e}")
            return {}

    def _calculate_hash(self, file_path, algorithm='sha256'):
        try:
            hash_func = getattr(hashlib, algorithm)()
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_func.update(chunk)
            return hash_func.hexdigest()
        except Exception as e:
            logger.error(f"Hash calculation error: {e}")
            return ""

    # ── unique analyses (not duplicated in the main pipeline) ────────────

    def _analyze_apk(self, file_path):
        """APK analysis"""
        result = {'type': 'APK Analysis', 'details': {}}
        if not ANDROGUARD_AVAILABLE:
            result['details']['error'] = 'androguard library not available'
            return result
        try:
            apk = APK(file_path)
            result['details']['package_name'] = apk.get_package()
            result['details']['version'] = apk.get_androidversion_name()

            dangerous_permissions = [
                'android.permission.READ_SMS',
                'android.permission.SEND_SMS',
                'android.permission.ACCESS_FINE_LOCATION',
                'android.permission.CAMERA',
                'android.permission.RECORD_AUDIO',
                'android.permission.READ_CONTACTS',
                'android.permission.WRITE_CONTACTS',
            ]
            permissions = apk.get_permissions()
            suspicious_perms = [p for p in permissions if p in dangerous_permissions]
            result['details']['suspicious_permissions'] = suspicious_perms
        except Exception as e:
            logger.warning(f"APK analysis error: {e}")
            result['details']['error'] = f"APK analysis failed: {str(e)}"
        return result

    def _analyze_jar(self, file_path):
        """JAR analysis"""
        result = {'type': 'JAR Analysis', 'details': {}}
        try:
            with zipfile.ZipFile(file_path, 'r') as jar:
                if 'META-INF/MANIFEST.MF' in jar.namelist():
                    manifest = jar.read('META-INF/MANIFEST.MF').decode('utf-8', errors='ignore')
                    result['details']['manifest'] = manifest[:500]
                class_files = [n for n in jar.namelist() if n.endswith('.class')]
                result['details']['class_files_count'] = len(class_files)
                suspicious_files = [n for n in jar.namelist()
                                    if any(ext in n for ext in ['.exe', '.dll', '.so'])]
                result['details']['suspicious_embedded_files'] = suspicious_files
        except Exception as e:
            logger.warning(f"JAR analysis error: {e}")
            result['details']['error'] = str(e)
        return result

    def _analyze_elf(self, file_path):
        """ELF file analysis"""
        result = {'type': 'ELF Analysis', 'details': {}}
        try:
            with open(file_path, 'rb') as f:
                header = f.read(4)
                if header != b'\x7fELF':
                    result['details']['valid_elf'] = False
                    return result
                result['details']['valid_elf'] = True
                f.seek(0)
                content = f.read()

            strings = re.findall(b'[\x20-\x7e]{4,}', content)
            suspicious_strings = []
            for s in strings[:100]:
                sv = s.decode('ascii', errors='ignore')
                if any(kw in sv.lower() for kw in
                       ['/bin/sh', 'system', 'execve', 'malware', 'exploit', 'backdoor']):
                    suspicious_strings.append(sv)
            result['details']['suspicious_strings'] = suspicious_strings[:20]
        except Exception as e:
            logger.warning(f"ELF analysis error: {e}")
            result['details']['error'] = str(e)
        return result

    def _analyze_python(self, file_path):
        """Python script analysis"""
        result = {'type': 'Python Analysis', 'details': {}}
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            dangerous_imports = ['os.system', 'subprocess', 'eval', 'exec', 'compile']
            found = [i for i in dangerous_imports if i in content]
            result['details']['dangerous_imports'] = found
            suspicious_patterns = {
                'system_calls': len(re.findall(r'os\.system|subprocess\.call|subprocess\.Popen', content)),
                'eval_exec': len(re.findall(r'eval\(|exec\(|compile\(', content)),
                'file_operations': len(re.findall(r'open\(|\.write\(|\.remove\(', content)),
                'network_operations': len(re.findall(r'urllib|requests\.|socket\.', content)),
            }
            result['details']['suspicious_patterns'] = suspicious_patterns
        except Exception as e:
            logger.warning(f"Python analysis error: {e}")
            result['details']['error'] = str(e)
        return result

    def _analyze_archive(self, file_path):
        """Archive analysis (TAR/GZ only — ZIP/RAR/7z handled elsewhere)"""
        result = {'type': 'Archive Analysis', 'details': {}}
        try:
            with zipfile.ZipFile(file_path, 'r') as archive:
                file_list = archive.namelist()
                result['details']['file_count'] = len(file_list)
                result['details']['files'] = file_list[:30]
                suspicious_extensions = ['.exe', '.dll', '.ps1', '.js', '.vbs', '.bat', '.cmd', '.scr']
                result['details']['suspicious_files'] = [
                    f for f in file_list
                    if any(f.lower().endswith(ext) for ext in suspicious_extensions)
                ]
        except Exception as e:
            logger.warning(f"Archive analysis error: {e}")
            result['details']['error'] = str(e)
        return result

    def _analyze_generic(self, file_path):
        """Generic file analysis — keyword scan of printable strings"""
        result = {'type': 'Generic Analysis', 'details': {}}
        _GENERIC_KEYWORDS = [
            'CreateRemoteThread', 'VirtualAlloc', 'WriteProcessMemory',
            'keylogger', 'ransomware', 'trojan', 'backdoor', 'botnet',
            'spyware', 'cryptolocker', 'miner', 'exploit', 'payload',
        ]
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            text = content.decode('utf-8', errors='ignore')[:100_000]
            lower = text.lower()
            found = [kw for kw in _GENERIC_KEYWORDS if kw.lower() in lower]
            result['details']['malicious_keywords'] = found[:20]
        except Exception as e:
            logger.warning(f"Generic analysis error: {e}")
            result['details']['error'] = str(e)
        return result

    # ── scoring ──────────────────────────────────────────────────────────

    def _calculate_risk_score(self, analysis_result):
        """Calculate risk score (0-100)"""
        score = 0
        score += len(analysis_result.get('threats_detected', [])) * 10
        score += len(analysis_result.get('warnings', [])) * 5

        details = analysis_result.get('analysis_details', {})
        if 'suspicious_permissions' in details:
            score += len(details['suspicious_permissions']) * 5
        if 'suspicious_patterns' in details and isinstance(details['suspicious_patterns'], dict):
            score += sum(details['suspicious_patterns'].values()) * 2
        return min(100, score)
