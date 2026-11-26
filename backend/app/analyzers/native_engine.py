import logging
import os
import math
import tempfile
from typing import Dict, Any, List, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

# Backward-compatible alias so existing imports keep working
NativeEngine = None  # defined after class


class StringPatternAnalyzer:
    """
    Static string-pattern analyzer.

    Scans raw file bytes for API names, syscall strings, registry paths,
    network indicators and other patterns that *may* indicate malicious
    intent.  This is **not** dynamic / behavioural analysis — no code is
    executed.  Results should be interpreted as "these strings are present
    in the file" rather than "these behaviours were observed".
    """

    def __init__(self):
        self.max_execution_time = 60
        self.isolated_path = tempfile.mkdtemp(prefix="sandbox_")

    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Scan file bytes for suspicious string patterns (static analysis — no execution)."""
        result = {
            "native_analysis": {
                "analysis_type": "string_pattern_scan",
                "disclaimer": (
                    "These findings are based on static string/byte pattern "
                    "matching only. No code was executed. The presence of an "
                    "API name string does not prove the API is actually called."
                ),
                "executed": False,
                "syscalls": [],
                "file_operations": [],
                "network_connections": [],
                "process_creation": [],
                "registry_operations": [],
                "memory_operations": [],
                "api_calls": [],
                "thread_operations": [],
                "security_flags": [],
                "signature_check": [],
                "code_injection_attempts": [],
                "credential_access": [],
                "defense_evasion": [],
                "errors": [],
                "summary": {
                    "total_operations": 0,
                    "suspicious_count": 0,
                    "risk_score": 0
                }
            }
        }
        file_extension = Path(file_path).suffix.lower()
        if file_extension not in ['.exe', '.dll', '.ps1', '.js', '.vbs', '.bat', '.cmd', '.py']:
            result["native_analysis"]["errors"].append("File type not suitable for string-pattern analysis")
            return result
        try:
            with open(file_path, 'rb') as f:
                file_content = f.read()
                file_size = len(file_content)
            result["native_analysis"]["executed"] = True
            result["native_analysis"]["syscalls"] = self._detect_syscalls(file_content, file_extension)
            result["native_analysis"]["file_operations"] = self._detect_file_operations(file_content, file_size)
            result["native_analysis"]["network_connections"] = self._detect_network_behavior(file_content)
            result["native_analysis"]["process_creation"] = self._detect_process_behavior(file_content, file_extension)
            result["native_analysis"]["registry_operations"] = self._detect_registry_access(file_content)
            result["native_analysis"]["memory_operations"] = self._detect_memory_behavior(file_content, file_size)
            result["native_analysis"]["api_calls"] = self._detect_suspicious_apis(file_content)
            result["native_analysis"]["thread_operations"] = self._detect_thread_behavior(file_content)
            result["native_analysis"]["security_flags"] = self._check_security_flags(file_content, file_size)
            result["native_analysis"]["signature_check"] = self._check_signatures(file_content)
            result["native_analysis"]["code_injection_attempts"] = self._detect_code_injection(file_content)
            result["native_analysis"]["credential_access"] = self._detect_credential_access(file_content)
            result["native_analysis"]["defense_evasion"] = self._detect_defense_evasion(file_content, file_extension)
            result["native_analysis"]["summary"] = self._calculate_summary(result["native_analysis"])
        except Exception as e:
            result["native_analysis"]["errors"].append(f"String-pattern analysis error: {str(e)}")
            logger.warning(f"String-pattern analyzer error: {str(e)}")
        return result

    def _detect_syscalls(self, content: bytes, file_ext: str) -> List[Dict[str, Any]]:
        """Detect suspicious syscalls in file content"""
        syscalls = []
        syscall_patterns = {
            b'NtCreateFile': {'risk': 'medium', 'category': 'file_access'},
            b'NtWriteFile': {'risk': 'medium', 'category': 'file_modification'},
            b'NtReadFile': {'risk': 'low', 'category': 'file_access'},
            b'NtDeleteFile': {'risk': 'high', 'category': 'file_deletion'},
            b'NtProtectVirtualMemory': {'risk': 'critical', 'category': 'memory_manipulation'},
            b'NtAllocateVirtualMemory': {'risk': 'high', 'category': 'memory_manipulation'},
            b'NtCreateThread': {'risk': 'critical', 'category': 'process_manipulation'},
            b'NtCreateProcess': {'risk': 'critical', 'category': 'process_creation'},
            b'NtOpenProcess': {'risk': 'high', 'category': 'process_access'},
            b'CreateRemoteThread': {'risk': 'critical', 'category': 'code_injection'},
            b'VirtualProtect': {'risk': 'high', 'category': 'memory_manipulation'},
            b'VirtualAlloc': {'risk': 'high', 'category': 'memory_allocation'},
            b'WriteProcessMemory': {'risk': 'critical', 'category': 'code_injection'},
            b'ReadProcessMemory': {'risk': 'high', 'category': 'memory_access'},
        }
        for pattern, info in syscall_patterns.items():
            if pattern in content:
                syscalls.append({
                    "syscall": pattern.decode('utf-8', errors='ignore'),
                    "risk": info['risk'],
                    "category": info['category'],
                    "matched": True
                })
        if not syscalls:
            if b'kernel32' in content.lower() or b'ntdll' in content.lower():
                syscalls.append({
                    "syscall": "Windows API imports detected",
                    "risk": "low",
                    "category": "api_loading",
                    "matched": True
                })
        return syscalls[:20]
    def _detect_file_operations(self, content: bytes, file_size: int) -> List[Dict[str, Any]]:
        """Detect file I/O operations with improved accuracy and context"""
        operations = []
        import re
        
        # More specific patterns for file paths - require path context
        suspicious_path_patterns = [
            # System critical files (high risk)
            (rb'[\\/](\$MFT|\$Boot|\$LogFile|SAM\.|SYSTEM)[\\/\s\x00]', 'high', 'System critical file access'),
            (rb'[Cc]:[\\/][Ww]indows[\\/][Ss]ystem32[\\/]', 'high', 'System32 directory access'),
            (rb'[Cc]:[\\/][Ww]indows[\\/][Ss]yswow64[\\/]', 'high', 'SysWOW64 directory access'),
            
            # User data directories (require full path context)
            (rb'[\\/]AppData[\\/]Roaming[\\/][^\\/\x00]{0,50}[\\/]cookies[\\/\s\x00]', 'high', 'Browser cookies access - potential credential theft'),
            (rb'[\\/]AppData[\\/]Local[\\/][^\\/\x00]{0,50}[\\/]cookies[\\/\s\x00]', 'high', 'Browser cookies access - potential credential theft'),
            (rb'[Cc]ookies[\\/][^\\/\x00]{0,100}\.(txt|db|sqlite|dat)[\s\x00]', 'high', 'Cookie file access detected'),
            
            # Temp directory (require API call context)
            (rb'(GetTempPath|GetTempFileName|TEMP[\\/]|temp[\\/])[^\\/\x00]{0,100}\.(exe|dll|bat|ps1|vbs)[\s\x00]', 'medium', 'Temporary executable file creation'),
            (rb'[\\/]Temp[\\/][^\\/\x00]{0,100}\.(exe|dll|bat|ps1|vbs)[\s\x00]', 'medium', 'Temporary directory executable access'),
            
            # Password files
            (rb'[\\/](passwords?|credentials?|login)[\\/][^\\/\x00]{0,50}\.(txt|db|xml|json)[\s\x00]', 'high', 'Password file access'),
            (rb'[\\/]AppData[\\/][^\\/\x00]{0,50}[\\/](passwords?|credentials?)[\\/\s\x00]', 'high', 'Credential storage access'),
        ]
        
        # Check each pattern with context
        for pattern, risk_level, description in suspicious_path_patterns:
            matches = list(re.finditer(pattern, content))
            if matches:
                # Only report if we find actual path-like structures
                for match in matches:
                    matched_text = match.group(0).decode('utf-8', errors='ignore')[:100]
                    operations.append({
                        "operation": "access",
                        "path": matched_text.strip('\x00'),
                        "risk": risk_level,
                        "suspicious": True,
                        "description": description,
                        "evidence": f"Pattern match: {pattern.pattern[:50]}..."
                    })
        
        # File deletion APIs (more specific)
        deletion_patterns = [
            (rb'DeleteFile[AW]?\s*\(', 'high', 'DeleteFile API call detected'),
            (rb'Remove-Item\s+[\'"][^\'"]+[\'"]', 'high', 'PowerShell file deletion'),
            (rb'unlink\s*\(', 'high', 'Unix file deletion'),
            (rb'RemoveFile\s*\(', 'high', 'File removal API'),
        ]
        
        for pattern, risk_level, description in deletion_patterns:
            if re.search(pattern, content):
                operations.append({
                    "operation": "delete",
                    "pattern": description,
                    "risk": risk_level,
                    "suspicious": True,
                    "description": description,
                    "evidence": f"API pattern detected: {pattern.pattern[:50]}..."
                })
        
        # File copying (less suspicious but still notable)
        copy_patterns = [
            (rb'CopyFile[AW]?\s*\(', 'medium', 'CopyFile API call'),
            (rb'Copy-Item\s+[\'"][^\'"]+[\'"]', 'medium', 'PowerShell file copy'),
        ]
        
        for pattern, risk_level, description in copy_patterns:
            if re.search(pattern, content):
                operations.append({
                    "operation": "copy",
                    "pattern": description,
                    "risk": risk_level,
                    "suspicious": False,
                    "description": description,
                    "evidence": f"API pattern detected: {pattern.pattern[:50]}..."
                })
        
        # Remove duplicates based on description
        seen = set()
        unique_operations = []
        for op in operations:
            key = (op.get("operation"), op.get("path") or op.get("pattern"))
            if key not in seen:
                seen.add(key)
                unique_operations.append(op)
        
        return unique_operations
    def _detect_network_behavior(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect network connectivity attempts"""
        connections = []
        network_apis = [
            b'HttpSendRequest', b'InternetConnect', b'HttpOpenRequest',
            b'WinHttpConnect', b'WinHttpOpenRequest', b'WinHttpSendRequest',
            b'socket', b'connect', b'send', b'recv',
            b'URLDownloadToFile', b'URLDownloadToCacheFile'
        ]
        suspicious_ips = [b'192.168.', b'10.0.', b'172.16.']
        external_domains = []
        for api in network_apis:
            if api in content:
                connections.append({
                    "api": api.decode('utf-8', errors='ignore'),
                    "type": "outbound",
                    "suspicious": False
                })
        if b'http://' in content or b'https://' in content:
            connections.append({
                "type": "URL_detected",
                "pattern": "HTTP/HTTPS connection",
                "suspicious": False
            })
        return connections
    def _detect_process_behavior(self, content: bytes, file_ext: str) -> List[Dict[str, Any]]:
        """Detect process manipulation attempts"""
        processes = []
        process_patterns = {
            b'CreateProcess': 'critical',
            b'ShellExecute': 'high',
            b'WinExec': 'high',
            b'cmd.exe': 'high',
            b'powershell.exe': 'high',
            b'wscript.exe': 'high',
            b'cscript.exe': 'high',
            b'mshta.exe': 'critical',
            b'rundll32.exe': 'high',
            b'regsvr32.exe': 'critical',
        }
        for pattern, risk in process_patterns.items():
            if pattern in content:
                processes.append({
                    "process": pattern.decode('utf-8', errors='ignore'),
                    "risk": risk,
                    "type": "execution",
                    "suspicious": True
                })
        return processes
    def _detect_registry_access(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect registry access attempts"""
        registry_ops = []
        registry_keys = [
            b'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
            b'HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
            b'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
            b'SYSTEM\\CurrentControlSet\\Services',
        ]
        for key in registry_keys:
            if key in content:
                registry_ops.append({
                    "operation": "access",
                    "key": key.decode('utf-8', errors='ignore'),
                    "risk": "high",
                    "suspicious": True
                })
        return registry_ops
    def _detect_memory_behavior(self, content: bytes, file_size: int) -> List[Dict[str, Any]]:
        """Detect memory manipulation attempts"""
        memory_ops = []
        if b'VirtualAlloc' in content or b'VirtualProtect' in content:
            memory_ops.append({
                "operation": "allocation",
                "pattern": "Virtual memory manipulation",
                "risk": "high"
            })
        if b'HeapAlloc' in content or b'HeapCreate' in content:
            memory_ops.append({
                "operation": "heap_manipulation",
                "pattern": "Heap memory operations",
                "risk": "medium"
            })
        if file_size > 10 * 1024 * 1024:
            memory_ops.append({
                "operation": "large_binary",
                "pattern": f"Large binary content ({file_size} bytes)",
                "risk": "low"
            })
        return memory_ops
    def _detect_suspicious_apis(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect suspicious Windows API calls"""
        apis = []
        suspicious_api_patterns = [
            b'GetProcAddress',
            b'LoadLibrary',
            b'VirtualProtectEx',
            b'WriteProcessMemory',
            b'CreateRemoteThread',
            b'SuspendThread',
            b'SetWindowsHookEx',
            b'RegSetValueEx',
            b'RegCreateKeyEx',
            b'URLDownloadToFile',
        ]
        for pattern in suspicious_api_patterns:
            if pattern in content:
                apis.append({
                    "api": pattern.decode('utf-8', errors='ignore'),
                    "category": "suspicious",
                    "risk": "high"
                })
        return apis
    def _detect_thread_behavior(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect thread manipulation"""
        threads = []
        if b'CreateThread' in content or b'NtCreateThread' in content:
            threads.append({
                "operation": "thread_creation",
                "pattern": "Thread creation detected",
                "risk": "high"
            })
        if b'ExitThread' in content or b'TerminateThread' in content:
            threads.append({
                "operation": "thread_termination",
                "pattern": "Thread termination detected",
                "risk": "medium"
            })
        return threads
    def _check_security_flags(self, content: bytes, file_size: int) -> List[Dict[str, Any]]:
        """Check for security-related flags"""
        flags = []
        if file_size > 0:
            byte_counts = {}
            for byte in content[:min(8192, len(content))]:
                byte_counts[byte] = byte_counts.get(byte, 0) + 1
            if byte_counts:
                entropy = -sum((count / len(content)) * math.log2(count / len(content))
                              for count in byte_counts.values())
                if entropy > 7.5:
                    flags.append({
                        "flag": "high_entropy",
                        "value": f"{entropy:.2f}",
                        "risk": "high",
                        "indicator": "Potential encryption/packing"
                    })
        zero_sequences = content.count(b'\x00' * 16)
        if zero_sequences > 10:
            flags.append({
                "flag": "code_caves",
                "value": f"{zero_sequences} sequences",
                "risk": "medium",
                "indicator": "Potential code injection space"
            })
        return flags
    def _check_signatures(self, content: bytes) -> List[Dict[str, Any]]:
        """Check digital signatures"""
        signatures = []
        if b'BEGIN CERTIFICATE' in content or b'PKCS' in content:
            signatures.append({
                "type": "certificate_detected",
                "valid": True,
                "risk": "low"
            })
        else:
            signatures.append({
                "type": "no_signature",
                "valid": False,
                "risk": "medium",
                "indicator": "Unsigned binary"
            })
        return signatures
    def _detect_code_injection(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect code injection attempts"""
        injections = []
        injection_patterns = [
            b'WriteProcessMemory',
            b'VirtualAllocEx',
            b'CreateRemoteThread',
            b'shellcode',
            b'<script>',
            b'eval(',
            b'exec(',
        ]
        for pattern in injection_patterns:
            if pattern in content:
                injections.append({
                    "type": "injection_detected",
                    "pattern": pattern.decode('utf-8', errors='ignore'),
                    "risk": "critical"
                })
        return injections
    def _detect_credential_access(self, content: bytes) -> List[Dict[str, Any]]:
        """Detect credential access attempts"""
        credentials = []
        credential_patterns = [
            b'password',
            b'passwd',
            b'pwd',
            b'credential',
            b'token',
            b'auth',
            b'login',
            b'getpass',
        ]
        for pattern in credential_patterns:
            if pattern in content:
                credentials.append({
                    "type": "credential_access",
                    "pattern": pattern.decode('utf-8', errors='ignore'),
                    "risk": "high"
                })
                break
        return credentials
    def _detect_defense_evasion(self, content: bytes, file_ext: str) -> List[Dict[str, Any]]:
        """Detect defense evasion techniques"""
        evasion = []
        evasion_patterns = [
            b'IsDebuggerPresent',
            b'CheckRemoteDebuggerPresent',
            b'NtQueryInformationProcess',
            b'OutputDebugString',
            b'CloseHandle',
            b'ZwSetInformationThread',
            b'Sleep',
            b'DelayLoad',
        ]
        for pattern in evasion_patterns:
            if pattern in content:
                evasion.append({
                    "technique": pattern.decode('utf-8', errors='ignore'),
                    "category": "anti-debugging" if b'Debug' in pattern else "evasion",
                    "risk": "high"
                })
        if file_ext in ['.js', '.vbs', '.ps1']:
            if b'fromCharCode' in content or b'unescape' in content:
                evasion.append({
                    "technique": "string_obfuscation",
                    "category": "obfuscation",
                    "risk": "high"
                })
        return evasion
    def _calculate_summary(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate summary statistics from analysis results"""
        total_ops = 0
        suspicious_count = 0
        critical_count = 0
        for key in ['syscalls', 'file_operations', 'network_connections', 'process_creation',
                    'registry_operations', 'memory_operations', 'api_calls', 'code_injection_attempts',
                    'credential_access', 'defense_evasion']:
            items = analysis.get(key, [])
            total_ops += len(items)
            for item in items:
                if isinstance(item, dict):
                    if item.get('risk') == 'critical':
                        critical_count += 1
                        suspicious_count += 1
                    elif item.get('risk') == 'high':
                        suspicious_count += 1
                    elif item.get('suspicious'):
                        suspicious_count += 1
        risk_score = min(critical_count * 25 + suspicious_count * 5, 100)
        return {
            "total_operations": total_ops,
            "suspicious_count": suspicious_count,
            "critical_count": critical_count,
            "risk_score": risk_score,
        }


# Backward-compatible alias
NativeEngine = StringPatternAnalyzer
