"""
Enhanced script file analyzer for PowerShell, JavaScript, VBS, BAT, Python.

Includes the ZorboxScriptAuditor (AST-based) for deep Python analysis:
  - import_graph: modules, aliases, risk flags
  - function_calls: names, line numbers, code context (±1 line)
  - suspicious_strings: values with surrounding context
"""
import ast
import os
import re
import base64
import logging
from typing import Dict, Any, List
from pathlib import Path

logger = logging.getLogger(__name__)


# ── Dangerous module / function lookup tables ─────────────────────────────────

_DANGEROUS_MODULES = {
    "os", "subprocess", "shutil", "ctypes", "socket", "http", "urllib",
    "requests", "paramiko", "ftplib", "smtplib", "telnetlib", "pickle",
    "shelve", "marshal", "importlib", "runpy", "code", "codeop",
    "compileall", "py_compile", "webbrowser", "antigravity",
    "winreg", "mmap", "multiprocessing", "signal", "tempfile",
    "pathlib", "zipfile", "tarfile", "gzip", "bz2", "lzma",
    "ssl", "hashlib", "hmac", "secrets",
}

_HIGH_RISK_MODULES = {
    "ctypes", "subprocess", "pickle", "marshal", "socket", "winreg",
    "paramiko", "mmap", "importlib", "runpy",
}

_DANGEROUS_FUNCTIONS = {
    "eval", "exec", "compile", "execfile", "__import__",
    "getattr", "setattr", "delattr", "globals", "locals",
    "os.system", "os.popen", "os.exec", "os.spawn",
    "subprocess.call", "subprocess.run", "subprocess.Popen",
    "subprocess.check_output", "subprocess.check_call",
    "pickle.loads", "pickle.load", "marshal.loads",
    "ctypes.windll", "ctypes.cdll",
    "socket.socket", "socket.connect",
    "open",  # tracked but lower risk
}

_SUSPICIOUS_STRING_PATTERNS = [
    # Network / C2
    (r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', "IP-based URL (possible C2)"),
    (r'https?://[a-z0-9\-]+\.[a-z]{2,6}(?:/[^\s"\']*)?', "URL literal"),
    (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', "Raw IP address"),
    # Registry / persistence
    (r'HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU', "Windows registry reference"),
    (r'\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', "Autorun registry path"),
    # File system
    (r'C:\\Windows\\System32', "System32 path reference"),
    (r'/etc/passwd|/etc/shadow', "Unix credential file reference"),
    (r'/tmp/\S+', "Temp directory path"),
    # Crypto / encoding
    (r'-----BEGIN\s+(RSA\s+)?PRIVATE KEY-----', "Embedded private key"),
    (r'password\s*=\s*["\'][^"\']+["\']', "Hardcoded password"),
    (r'api[_-]?key\s*=\s*["\'][^"\']+["\']', "Hardcoded API key"),
]


class ZorboxScriptAuditor:
    """
    AST-based deep auditor for Python scripts.

    Extracts:
      - import_graph: every import with module name, alias, and risk flag
      - function_calls: every call site with name, line number, and ±1 line context
      - suspicious_strings: string literals matching known-bad patterns
    """

    def audit(self, file_path: str) -> Dict[str, Any]:
        """Run AST-based audit on a Python file. Returns enriched dict."""
        result = {
            "import_graph": [],
            "function_calls": [],
            "suspicious_strings": [],
        }
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
                source = fh.read()
            lines = source.splitlines()

            try:
                tree = ast.parse(source, filename=file_path)
            except SyntaxError as exc:
                logger.warning("AST parse failed for %s: %s", file_path, exc)
                return result

            result["import_graph"] = self._extract_import_graph(tree)
            result["function_calls"] = self._extract_function_calls(tree, lines)
            result["suspicious_strings"] = self._extract_suspicious_strings(tree, lines)

        except Exception as exc:
            logger.error("ZorboxScriptAuditor error on %s: %s", file_path, exc)

        return result

    # ── Import graph ─────────────────────────────────────────────────────────

    @staticmethod
    def _extract_import_graph(tree: ast.AST) -> List[Dict[str, Any]]:
        """Walk AST for Import / ImportFrom nodes."""
        graph: List[Dict[str, Any]] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod = alias.name
                    top = mod.split(".")[0]
                    graph.append({
                        "module": mod,
                        "alias": alias.asname,
                        "line": node.lineno,
                        "risk": "high" if top in _HIGH_RISK_MODULES
                               else "medium" if top in _DANGEROUS_MODULES
                               else "low",
                    })
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                top = mod.split(".")[0]
                for alias in node.names:
                    graph.append({
                        "module": f"{mod}.{alias.name}" if mod else alias.name,
                        "alias": alias.asname,
                        "line": node.lineno,
                        "risk": "high" if top in _HIGH_RISK_MODULES
                               else "medium" if top in _DANGEROUS_MODULES
                               else "low",
                    })
        return graph

    # ── Function calls ───────────────────────────────────────────────────────

    @staticmethod
    def _extract_function_calls(tree: ast.AST, lines: List[str]) -> List[Dict[str, Any]]:
        """Walk AST for Call nodes and capture ±1 line context."""
        calls: List[Dict[str, Any]] = []
        seen = set()  # (name, lineno) dedup

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            # Resolve callable name
            func_node = node.func
            if isinstance(func_node, ast.Name):
                name = func_node.id
            elif isinstance(func_node, ast.Attribute):
                parts = []
                obj = func_node
                while isinstance(obj, ast.Attribute):
                    parts.append(obj.attr)
                    obj = obj.value
                if isinstance(obj, ast.Name):
                    parts.append(obj.id)
                name = ".".join(reversed(parts))
            else:
                continue

            lineno = node.lineno
            key = (name, lineno)
            if key in seen:
                continue
            seen.add(key)

            # ±1 line context (0-indexed)
            idx = lineno - 1
            ctx_start = max(0, idx - 1)
            ctx_end = min(len(lines), idx + 2)
            context = "\n".join(lines[ctx_start:ctx_end])

            # Check if this is a known dangerous function
            is_dangerous = name in _DANGEROUS_FUNCTIONS or any(
                name.startswith(d) for d in _DANGEROUS_FUNCTIONS
            )

            calls.append({
                "name": name,
                "line": lineno,
                "context": context,
                "dangerous": is_dangerous,
            })

        return calls

    # ── Suspicious strings ───────────────────────────────────────────────────

    @staticmethod
    def _extract_suspicious_strings(tree: ast.AST, lines: List[str]) -> List[Dict[str, Any]]:
        """Scan string constants in the AST for suspicious patterns."""
        findings: List[Dict[str, Any]] = []
        seen_values = set()

        for node in ast.walk(tree):
            # Str constants (Python 3.8+: ast.Constant)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
            else:
                continue

            if len(value) < 4 or value in seen_values:
                continue
            seen_values.add(value)

            for pattern, description in _SUSPICIOUS_STRING_PATTERNS:
                if re.search(pattern, value, re.IGNORECASE):
                    lineno = getattr(node, "lineno", 0)
                    idx = lineno - 1
                    ctx_start = max(0, idx - 1)
                    ctx_end = min(len(lines), idx + 2)
                    context = "\n".join(lines[ctx_start:ctx_end])

                    findings.append({
                        "value": value[:120] + ("…" if len(value) > 120 else ""),
                        "pattern": description,
                        "line": lineno,
                        "context": context,
                    })
                    break  # one match per string is enough

        return findings


class EnhancedScriptAnalyzer:
    """Enhanced Script File Analysis"""

    def __init__(self):
        self._ast_auditor = ZorboxScriptAuditor()

    def analyze(self, file_path: str, file_extension: str) -> Dict[str, Any]:
        """Comprehensively analyzes script file"""
        result = {
            "threats": [],
            "analysis_details": {},
            "script_analysis": {
                "file_statistics": {},
                "encoded_payloads": [],
                "obfuscation_techniques": [],
                "suspicious_functions": [],
                "network_indicators": [],
                "file_operations": [],
                "system_interactions": [],
                "risk_indicators": {},
                "code_patterns": [],
                "import_graph": [],
                "function_calls": [],
                "suspicious_strings": [],
            }
        }
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            result["script_analysis"]["file_statistics"] = self._get_file_statistics(content, file_path)
            analysis_results = self._comprehensive_analysis(content, file_extension)
            for key, value in analysis_results.items():
                if key in result["script_analysis"]:
                    result["script_analysis"][key].extend(value)
                elif key == "threats":
                    result["threats"].extend(value)
                else:
                    result["script_analysis"][key] = value

            # ── AST-based deep audit (Python only) ──────────────────
            if file_extension.lower() == ".py":
                ast_data = self._ast_auditor.audit(file_path)
                result["script_analysis"]["import_graph"] = ast_data.get("import_graph", [])
                result["script_analysis"]["function_calls"] = ast_data.get("function_calls", [])
                result["script_analysis"]["suspicious_strings"] = ast_data.get("suspicious_strings", [])

                # Generate extra threats from AST findings
                high_risk_imports = [i for i in ast_data.get("import_graph", []) if i["risk"] == "high"]
                if high_risk_imports:
                    result["threats"].append(
                        f"High-risk imports detected: {', '.join(i['module'] for i in high_risk_imports[:5])}"
                    )
                dangerous_calls = [c for c in ast_data.get("function_calls", []) if c.get("dangerous")]
                if dangerous_calls:
                    result["threats"].append(
                        f"Dangerous function calls: {', '.join(set(c['name'] for c in dangerous_calls[:5]))}"
                    )
                if ast_data.get("suspicious_strings"):
                    result["threats"].append(
                        f"Suspicious strings found: {len(ast_data['suspicious_strings'])} pattern(s) matched"
                    )

            result["script_analysis"]["risk_indicators"] = self._calculate_risk_indicators(result["script_analysis"])
        except Exception as e:
            result["analysis_details"]["script_analysis_error"] = str(e)
        return result
    
    def _get_file_statistics(self, content: str, file_path: str) -> Dict[str, Any]:
        """Calculates file statistics"""
        lines = content.split('\n')
        return {
            "total_lines": len(lines),
            "total_characters": len(content),
            "file_size_bytes": os.path.getsize(file_path),
            "non_empty_lines": len([line for line in lines if line.strip()]),
            "avg_line_length": len(content) / max(len(lines), 1),
            "comment_lines": len([line for line in lines if line.strip().startswith(('#', '//', '/*', '*', '"', "'"))]),
            "code_complexity": self._calculate_complexity(content)
        }
    
    def _calculate_complexity(self, content: str) -> int:
        """Calculates code complexity"""
        complexity_score = 0
        complexity_score += len(re.findall(r'(function|def|sub|procedure)\s+\w+', content, re.IGNORECASE))
        complexity_score += len(re.findall(r'(for|while|foreach|do)\s*\(', content, re.IGNORECASE))
        complexity_score += len(re.findall(r'(if|else|switch|case)\s*\(', content, re.IGNORECASE))
        return complexity_score
    
    def _comprehensive_analysis(self, content: str, file_extension: str) -> Dict[str, List[str]]:
        """Comprehensive script analysis"""
        results = {
            "threats": [],
            "encoded_payloads": [],
            "obfuscation_techniques": [],
            "suspicious_functions": [],
            "network_indicators": [],
            "file_operations": [],
            "system_interactions": [],
            "code_patterns": []
        }
        # Each sub-analysis is wrapped individually so that a crash in
        # one stage does not discard partial results from earlier stages.
        try:
            encoded_results = self._detailed_encoded_analysis(content)
            results["encoded_payloads"].extend(encoded_results["payloads"])
            if encoded_results["threats"]:
                results["threats"].extend(encoded_results["threats"])
        except Exception as e:
            logger.warning("Encoded payload analysis failed: %s", e)

        try:
            obfuscation_results = self._detailed_obfuscation_analysis(content)
            results["obfuscation_techniques"].extend(obfuscation_results["techniques"])
            if obfuscation_results["threats"]:
                results["threats"].extend(obfuscation_results["threats"])
        except Exception as e:
            logger.warning("Obfuscation analysis failed: %s", e)

        try:
            function_results = self._detailed_function_analysis(content, file_extension)
            results["suspicious_functions"].extend(function_results["functions"])
            if function_results["threats"]:
                results["threats"].extend(function_results["threats"])
        except Exception as e:
            logger.warning("Function analysis failed: %s", e)

        try:
            network_results = self._network_analysis(content)
            results["network_indicators"].extend(network_results["indicators"])
            if network_results["threats"]:
                results["threats"].extend(network_results["threats"])
        except Exception as e:
            logger.warning("Network analysis failed: %s", e)

        try:
            file_results = self._file_operation_analysis(content)
            results["file_operations"].extend(file_results["operations"])
            if file_results["threats"]:
                results["threats"].extend(file_results["threats"])
        except Exception as e:
            logger.warning("File operation analysis failed: %s", e)

        try:
            system_results = self._system_interaction_analysis(content)
            results["system_interactions"].extend(system_results["interactions"])
            if system_results["threats"]:
                results["threats"].extend(system_results["threats"])
        except Exception as e:
            logger.warning("System interaction analysis failed: %s", e)

        try:
            pattern_results = self._code_pattern_analysis(content, file_extension)
            results["code_patterns"].extend(pattern_results["patterns"])
            if pattern_results["threats"]:
                results["threats"].extend(pattern_results["threats"])
        except Exception as e:
            logger.warning("Code pattern analysis failed: %s", e)

        return results
    
    def _detailed_encoded_analysis(self, content: str) -> Dict[str, List[str]]:
        """Detailed encoded payload analysis"""
        results = {"payloads": [], "threats": []}
        base64_pattern = r'[A-Za-z0-9+/]{40,}={0,2}'
        base64_matches = re.findall(base64_pattern, content)
        for i, match in enumerate(base64_matches[:10]):
            try:
                decoded = base64.b64decode(match)
                if len(decoded) > 10:
                    results["payloads"].append({
                        "type": "Base64",
                        "position": f"Match #{i+1}",
                        "original_length": len(match),
                        "decoded_length": len(decoded),
                        "sample": match[:50] + "..." if len(match) > 50 else match,
                        "risk_level": "HIGH" if len(decoded) > 100 else "MEDIUM"
                    })
                    if len(decoded) > 100:
                        results["threats"].append(f"Large Base64 encoded payload detected ({len(decoded)} bytes)")
            except Exception:
                pass
        
        hex_pattern = r'(?:[0-9A-Fa-f]{2}){20,}'
        hex_matches = re.findall(hex_pattern, content)
        if hex_matches:
            results["payloads"].append({
                "type": "Hex Encoding",
                "matches_found": len(hex_matches),
                "risk_level": "MEDIUM"
            })
            results["threats"].append(f"Hex encoded data detected ({len(hex_matches)} matches)")
        
        char_code_pattern = r'chr\(\d+\)'
        char_matches = re.findall(char_code_pattern, content, re.IGNORECASE)
        if len(char_matches) > 5:
            results["payloads"].append({
                "type": "Char Code Obfuscation",
                "technique": "chr() function usage",
                "instances": len(char_matches),
                "risk_level": "MEDIUM"
            })
            results["threats"].append(f"Char code obfuscation detected ({len(char_matches)} instances)")
        
        return results
    
    def _detailed_obfuscation_analysis(self, content: str) -> Dict[str, List[str]]:
        """Detailed obfuscation analysis"""
        results = {"techniques": [], "threats": []}
        long_strings = re.findall(r'"[^"]{100,}"', content)
        long_strings.extend(re.findall(r"'[^']{100,}'", content))
        if long_strings:
            results["techniques"].append({
                "technique": "Long Strings",
                "count": len(long_strings),
                "max_length": max([len(s) for s in long_strings]) if long_strings else 0,
                "risk_level": "HIGH" if len(long_strings) > 3 else "MEDIUM"
            })
            results["threats"].append(f"Long obfuscated strings detected ({len(long_strings)} found)")
        
        special_char_pattern = r'[^\w\s]{5,}'
        special_matches = re.findall(special_char_pattern, content)
        if len(special_matches) > 10:
            results["techniques"].append({
                "technique": "Special Character Concentration",
                "instances": len(special_matches),
                "risk_level": "HIGH"
            })
            results["threats"].append("High special character concentration - strong obfuscation indicator")
        
        concat_pattern = r'["\'][^"\']*["\']\s*[\+&]'
        concat_matches = re.findall(concat_pattern, content)
        if len(concat_matches) > 5:
            results["techniques"].append({
                "technique": "String Concatenation",
                "instances": len(concat_matches),
                "risk_level": "MEDIUM"
            })
        
        unicode_pattern = r'\\u[0-9A-Fa-f]{4}'
        unicode_matches = re.findall(unicode_pattern, content)
        if unicode_matches:
            results["techniques"].append({
                "technique": "Unicode Escapes",
                "instances": len(unicode_matches),
                "risk_level": "MEDIUM"
            })
        
        return results
    
    def _detailed_function_analysis(self, content: str, file_extension: str) -> Dict[str, List[str]]:
        """Detailed dangerous function analysis"""
        results = {"functions": [], "threats": []}
        dangerous_functions = {
            '.ps1': [
                {'name': 'Invoke-Expression', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'IEX', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'Start-Process', 'risk': 'HIGH', 'category': 'Process Creation'},
                {'name': 'Invoke-WebRequest', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'DownloadString', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'DownloadFile', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'WebClient', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'Net.WebClient', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'Add-Type', 'risk': 'MEDIUM', 'category': 'Code Injection'},
                {'name': 'Reflection', 'risk': 'HIGH', 'category': 'Code Injection'}
            ],
            '.js': [
                {'name': 'eval', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'exec', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'Function', 'risk': 'HIGH', 'category': 'Code Execution'},
                {'name': 'setTimeout', 'risk': 'MEDIUM', 'category': 'Code Execution'},
                {'name': 'setInterval', 'risk': 'MEDIUM', 'category': 'Code Execution'},
                {'name': 'ActiveXObject', 'risk': 'HIGH', 'category': 'COM Object'},
                {'name': 'WScript.Shell', 'risk': 'HIGH', 'category': 'Shell Access'},
                {'name': 'FileSystemObject', 'risk': 'HIGH', 'category': 'File System'}
            ],
            '.vbs': [
                {'name': 'CreateObject', 'risk': 'HIGH', 'category': 'COM Object'},
                {'name': 'Run', 'risk': 'HIGH', 'category': 'Process Execution'},
                {'name': 'Exec', 'risk': 'HIGH', 'category': 'Process Execution'},
                {'name': 'Eval', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'Execute', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'WScript.Shell', 'risk': 'HIGH', 'category': 'Shell Access'},
                {'name': 'FileSystemObject', 'risk': 'HIGH', 'category': 'File System'}
            ],
            '.bat': [
                {'name': 'reg add', 'risk': 'HIGH', 'category': 'Registry'},
                {'name': 'reg delete', 'risk': 'HIGH', 'category': 'Registry'},
                {'name': 'netsh', 'risk': 'HIGH', 'category': 'Network'},
                {'name': 'wmic', 'risk': 'HIGH', 'category': 'System Management'},
                {'name': 'bcdedit', 'risk': 'HIGH', 'category': 'Boot Configuration'},
                {'name': 'format', 'risk': 'CRITICAL', 'category': 'Destructive'},
                {'name': 'del /f', 'risk': 'HIGH', 'category': 'File System'},
                {'name': 'taskkill', 'risk': 'MEDIUM', 'category': 'Process Management'}
            ],
            '.py': [
                {'name': 'eval', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'exec', 'risk': 'CRITICAL', 'category': 'Code Execution'},
                {'name': 'os.system', 'risk': 'HIGH', 'category': 'System Command'},
                {'name': 'subprocess.call', 'risk': 'HIGH', 'category': 'Process Execution'},
                {'name': 'pickle.loads', 'risk': 'HIGH', 'category': 'Deserialization'},
                {'name': 'ctypes.windll', 'risk': 'HIGH', 'category': 'Native Code'},
                {'name': 'urllib.request', 'risk': 'MEDIUM', 'category': 'Network'}
            ]
        }
        file_ext = file_extension.lower()
        if file_ext in dangerous_functions:
            for func in dangerous_functions[file_ext]:
                pattern = re.escape(func['name'])
                if re.search(pattern, content, re.IGNORECASE):
                    results["functions"].append({
                        "function": func['name'],
                        "risk_level": func['risk'],
                        "category": func['category'],
                        "instances": len(re.findall(pattern, content, re.IGNORECASE))
                    })
                    if func['risk'] in ['CRITICAL', 'HIGH']:
                        results["threats"].append(f"Dangerous function detected: {func['name']} ({func['category']})")
        return results
    
    def _network_analysis(self, content: str) -> Dict[str, List[str]]:
        """Network activity analysis"""
        results = {"indicators": [], "threats": []}
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, content)
        if urls:
            results["indicators"].append({
                "type": "URLs Found",
                "count": len(urls),
                "sample": urls[:3],
                "risk_level": "HIGH" if len(urls) > 5 else "MEDIUM"
            })
            results["threats"].append(f"Network URLs detected ({len(urls)} found)")
        
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        ips = re.findall(ip_pattern, content)
        if ips:
            results["indicators"].append({
                "type": "IP Addresses",
                "count": len(ips),
                "sample": list(set(ips))[:3],
                "risk_level": "MEDIUM"
            })
        
        return results
    
    def _file_operation_analysis(self, content: str) -> Dict[str, List[str]]:
        """File operations analysis"""
        results = {"operations": [], "threats": []}
        file_operations = [
            {'pattern': r'File\.WriteAllText|FileWrite', 'name': 'File Write', 'risk': 'HIGH'},
            {'pattern': r'File\.Delete|Remove-Item|del\s+', 'name': 'File Delete', 'risk': 'HIGH'},
            {'pattern': r'File\.Copy|Copy-Item', 'name': 'File Copy', 'risk': 'MEDIUM'},
            {'pattern': r'File\.Move|Move-Item', 'name': 'File Move', 'risk': 'MEDIUM'},
            {'pattern': r'Directory\.CreateDirectory|New-Item', 'name': 'Directory Create', 'risk': 'MEDIUM'}
        ]
        for op in file_operations:
            matches = re.findall(op['pattern'], content, re.IGNORECASE)
            if matches:
                results["operations"].append({
                    "operation": op['name'],
                    "instances": len(matches),
                    "risk_level": op['risk']
                })
                if op['risk'] == 'HIGH':
                    results["threats"].append(f"Critical file operation: {op['name']}")
        return results
    
    def _system_interaction_analysis(self, content: str) -> Dict[str, List[str]]:
        """System interactions analysis"""
        results = {"interactions": [], "threats": []}
        system_operations = [
            {'pattern': r'Process\.Start|Start-Process', 'name': 'Process Start', 'risk': 'HIGH'},
            {'pattern': r'Registry\.SetValue|reg\s+add', 'name': 'Registry Modify', 'risk': 'HIGH'},
            {'pattern': r'ServiceController|New-Service', 'name': 'Service Control', 'risk': 'HIGH'},
            {'pattern': r'Environment\.SetEnvironmentVariable', 'name': 'Env Variable Set', 'risk': 'MEDIUM'},
            {'pattern': r'Thread\.Sleep|Start-Sleep', 'name': 'Sleep/Delay', 'risk': 'LOW'}
        ]
        for op in system_operations:
            matches = re.findall(op['pattern'], content, re.IGNORECASE)
            if matches:
                results["interactions"].append({
                    "interaction": op['name'],
                    "instances": len(matches),
                    "risk_level": op['risk']
                })
                if op['risk'] == 'HIGH':
                    results["threats"].append(f"Critical system interaction: {op['name']}")
        return results
    
    def _code_pattern_analysis(self, content: str, file_extension: str) -> Dict[str, List[str]]:
        """Code pattern analysis"""
        results = {"patterns": [], "threats": []}
        eval_patterns = [
            {'pattern': r'eval\s*\(', 'name': 'Eval Function', 'risk': 'CRITICAL'},
            {'pattern': r'exec\s*\(', 'name': 'Exec Function', 'risk': 'CRITICAL'},
            {'pattern': r'Execute\s*\(', 'name': 'Execute Method', 'risk': 'CRITICAL'},
            {'pattern': r'Function\s*\(', 'name': 'Function Constructor', 'risk': 'HIGH'}
        ]
        for pattern in eval_patterns:
            if re.search(pattern['pattern'], content, re.IGNORECASE):
                results["patterns"].append({
                    "pattern": pattern['name'],
                    "risk_level": pattern['risk'],
                    "description": "Dynamic code execution detected"
                })
                results["threats"].append(f"Suspicious code execution pattern: {pattern['name']}")
        
        obf_patterns = [
            {'pattern': r'fromCharCode', 'name': 'FromCharCode', 'risk': 'MEDIUM'},
            {'pattern': r'String\.fromCharCode', 'name': 'String FromCharCode', 'risk': 'MEDIUM'},
            {'pattern': r'\\x[0-9A-Fa-f]{2}', 'name': 'Hex Escapes', 'risk': 'MEDIUM'},
            {'pattern': r'\\[0-7]{3}', 'name': 'Octal Escapes', 'risk': 'MEDIUM'}
        ]
        for pattern in obf_patterns:
            matches = re.findall(pattern['pattern'], content, re.IGNORECASE)
            if matches:
                results["patterns"].append({
                    "pattern": pattern['name'],
                    "instances": len(matches),
                    "risk_level": pattern['risk'],
                    "description": "Character encoding obfuscation"
                })
        return results
    
    def _calculate_risk_indicators(self, analysis_data: Dict[str, Any]) -> Dict[str, Any]:
        """Calculates risk indicators"""
        risk_score = 0
        if analysis_data.get("encoded_payloads"):
            risk_score += len(analysis_data["encoded_payloads"]) * 2
        if analysis_data.get("obfuscation_techniques"):
            risk_score += len(analysis_data["obfuscation_techniques"]) * 3
        if analysis_data.get("suspicious_functions"):
            for func in analysis_data["suspicious_functions"]:
                if func.get("risk_level") == "CRITICAL":
                    risk_score += 5
                elif func.get("risk_level") == "HIGH":
                    risk_score += 3
                elif func.get("risk_level") == "MEDIUM":
                    risk_score += 1
        if analysis_data.get("network_indicators"):
            risk_score += len(analysis_data["network_indicators"])
        if analysis_data.get("file_operations"):
            for op in analysis_data["file_operations"]:
                if op.get("risk_level") == "HIGH":
                    risk_score += 3
        
        indicators = {
            "total_risk_score": risk_score,
            "risk_level": "CRITICAL" if risk_score > 20 else "HIGH" if risk_score > 10 else "MEDIUM" if risk_score > 5 else "LOW",
            "components_analyzed": len([key for key in analysis_data if analysis_data[key] and key != "risk_indicators"]),
            "threat_categories": list(set([key for key in analysis_data if analysis_data[key] and key != "risk_indicators"]))
        }
        return indicators

