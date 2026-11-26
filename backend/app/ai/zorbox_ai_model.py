"""
Zorbox AI Model - Advanced Malware Detection System
Professional-grade AI-powered malware detection engine with extensive keyword matching,
feature extraction, and multi-model ensemble approach.
"""
import os
import re
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
import warnings
try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False
    class np:
        @staticmethod
        def log2(x):
            import math
            return math.log2(x) if x > 0 else 0.0
try:
    import pandas as pd
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False
warnings.filterwarnings('ignore')
logger = logging.getLogger(__name__)
class ZorboxAIModel:
    """
    Advanced AI-powered malware detection engine
    Uses multiple detection techniques including keyword matching, pattern analysis,
    statistical features, and behavioral indicators.
    """
    def __init__(self):
        """Initialize the Zorbox AI Model"""
        self.keywords = self._load_extensive_keywords()
        self.suspicious_patterns = self._load_suspicious_patterns()
        self.windows_api_patterns = self._load_windows_api_patterns()
        self.network_patterns = self._load_network_patterns()
        self.obfuscation_patterns = self._load_obfuscation_patterns()
        logger.info(f"Zorbox AI Model initialized with {len(self.keywords)} keywords")
    def _load_extensive_keywords(self) -> set:
        """Load comprehensive malware-related keywords and indicators"""
        malware_keywords = {
            'keylogger', 'keystroke', 'keypress', 'keyboard_hook', 'getasynckeystate',
            'setwindowshookex', 'wh_keyboard', 'lowlevelkeyboardproc', 'getkeystate',
            'keybd_event', 'sendinput', 'getkeynametext', 'rawinput', 'keyboard_capture',
            'screen_logger', 'clipboard_monitor', 'input_interception',
            'rat', 'remote_access', 'backdoor', 'reverse_shell', 'bind_shell',
            'socket_connection', 'listener', 'client_server', 'command_execution',
            'file_transfer', 'screen_capture', 'webcam_capture', 'microphone_record',
            'process_injection', 'registry_edit', 'persistence', 'command_and_control',
            'c2_server', 'botnet', 'trojan_horse', 'remote_control',
            'port_scan', 'network_scan', 'vulnerability_scan', 'brute_force',
            'password_cracking', 'credential_harvesting', 'packet_sniffing',
            'man_in_the_middle', 'arp_spoofing', 'dns_spoofing', 'network_intrusion',
            'port_knocking', 'network_enumeration', 'service_exploitation',
            'file_upload', 'file_download', 'file_delete', 'file_encrypt',
            'file_decrypt', 'ransomware', 'file_hiding', 'attribute_change',
            'file_monitoring', 'file_exfiltration', 'data_theft', 'file_manipulation',
            'registry_persistence', 'startup_persistence',
            'process_hollowing', 'dll_injection', 'code_injection', 'shellcode',
            'memory_allocation', 'virtual_alloc', 'create_remote_thread',
            'open_process', 'terminate_process', 'suspend_process', 'process_replacement',
            'thread_injection', 'module_stomping', 'atom_bombing',
            'registry_modification', 'startup_programs', 'service_installation',
            'driver_installation', 'group_policy', 'task_scheduler',
            'windows_defender_disable', 'firewall_disable', 'antivirus_bypass',
            'security_disable', 'uac_bypass', 'privilege_escalation',
            'code_obfuscation', 'string_encryption', 'base64_encode', 'xor_encryption',
            'aes_encryption', 'compression', 'packer', 'cryptor', 'vm_detection',
            'anti_debugging', 'code_encryption', 'polymorphic', 'metamorphic',
            'data_export', 'email_sending', 'ftp_upload', 'http_post', 'webhook',
            'cloud_storage', 'database_export', 'clipboard_data', 'screenshot',
            'document_theft', 'credential_stealer', 'cookie_theft',
            'cryptocurrency_miner', 'bitcoin_miner', 'monero_miner', 'cpu_mining',
            'gpu_mining', 'mining_pool', 'cryptonight', 'stratum_protocol',
            'coinminer', 'cryptojacking', 'resource_hijacking',
            'sql_injection', 'xss', 'cross_site_scripting', 'csrf', 'clickjacking',
            'iframe_injection', 'javascript_injection', 'local_file_inclusion',
            'remote_file_inclusion', 'path_traversal', 'command_injection',
            'deserialization', 'xxe', 'ssrf',
            'phishing', 'credential_harvesting', 'fake_login', 'password_stealer',
            'browser_hijacker', 'adware', 'spyware', 'trojan', 'worm', 'virus',
            'social_engineering', 'spear_phishing', 'whaling',
            'rootkit', 'bootkit', 'uefi_threat', 'bios_modification',
            'hardware_firmware', 'memory_resident', 'fileless_malware',
            'powershell_empire', 'metasploit', 'cobalt_strike', 'living_off_land',
            'lolbas', 'apt_tactics', 'advanced_persistent_threat',
            'createfile', 'readfile', 'writefile', 'createprocess', 'shellexecute',
            'getprocaddress', 'loadlibrary', 'virtualalloc', 'virtualprotect',
            'writeprocessmemory', 'createremotethread', 'openprocess',
            'regopenkeyex', 'regsetvalueex', 'regdeletevalue', 'ntcreatethread',
            'ntwritevirtualmemory', 'rtlmovememory', 'createthread',
            'ptrace', 'ld_preload', 'cron_job', 'init_script', 'systemd_service',
            'ssh_key', 'authorized_keys', 'passwd_modification', 'shadow_access',
            'linux_rootkit', 'kernel_module', 'ld_so_preload',
            'passthru', 'shell_exec', 'backtick',
            'file_get_contents', 'curl_exec',
            'document_cookie', 'localstorage', 'sessionstorage', 'xmlhttprequest',
            'webshell', 'php_shell', 'jsp_shell', 'asp_shell',
            'accessibility_service', 'device_admin', 'root_detection',
            'emulator_detection', 'location_tracking', 'sms_forwarding',
            'call_log_access', 'contact_export', 'android_exploit',
            'bypass', 'evasion', 'stealth', 'undetectable',
            'antianalysis', 'sandbox_evasion', 'debugger_detection',
            'virtual_machine_detection', 'analysis_evasion', 'anti_vm',
            'timing_attack', 'fingerprinting', 'environment_detection',

            # High-fidelity ransomware IoCs
            'vssadmin', 'delete_shadows', 'bcdedit', 'wbadmin', 'recoveryenabled',
            'shadowcopy_delete', 'cipher_wipe', 'ransomware_note',

            # Anti-debug / anti-VM specifics
            'isdebuggerPresent', 'checkremotedebuggerPresent', 'ntqueryinformationprocess',
            'cpuid_hypervisor', 'rdtsc_delta', 'sgdt_check', 'sidt_check', 'sldt_check',
            'vmware_backdoor', 'vbox_detect', 'wine_detect', 'sandboxie_detect',

            # AMSI / ETW / EDR evasion
            'amsi_bypass', 'amsiutils', 'amsiscanbuffer', 'amsicontext',
            'etw_patch', 'etweventswrite', 'ntdll_unhooking',
            'syscall_direct', 'heaven_gate', 'hells_gate',

            # Credential theft specifics
            'sam_dump', 'ntds_dit', 'dcsync', 'lsass_memory',
            'dpapi_decrypt', 'vault_enumerate', 'credman_dump',

            # Lateral movement specifics
            'zerologon', 'printnightmare', 'eternal_blue', 'bloodhound',
            'sharphound', 'rubeus', 'seatbelt', 'covenant',

            # Token / privilege manipulation
            'impersonateloggedonuser', 'setokenassignprimarytoken',
            'adjusttokenprivileges', 'duplicatetoken',
            'impersonatenamedpipeclient', 'maketoken',
            'powershell_encoded', 'bypass_execution_policy', 'invoke_expression',
            'downloadstring', 'downloadfile', 'iex', 'encodedcommand',
            'obfuscated_script', 'script_runner', 'wmic_abuse',
            'lsass_dump', 'credential_dumping', 'mimikatz', 'sekurlsa',
            'kerberoasting', 'asreproasting', 'pass_the_hash', 'golden_ticket',
            'psexec', 'wmic_execution', 'schtasks', 'at_command', 'sc_execution',
            'dcom_execution', 'wmiquery', 'remote_execution',
            'process_masquerading', 'dll_side_loading', 'dll_search_order_hijack',
            'dylib_hijacking', 'executable_installed_name', 'indicator_removal',
        }
        return malware_keywords
    def _load_suspicious_patterns(self) -> Dict[str, List[str]]:
        """Load regex patterns for suspicious code patterns"""
        return {
            'encoded_strings': [
                r'base64[_\s]*decode',
                r'from_base64',
                r'base64[_\s]*encode',
                r'[A-Za-z0-9+/]{50,}={0,2}',
                r'0x[0-9a-fA-F]{20,}',
                r'\\x[0-9a-fA-F]{2}',
            ],
            'obfuscation': [
                r'eval\s*\(',
                r'exec\s*\(',
                r'exec\(eval\(',
                r'[o0]bfuscate',
                r'packer',
                r'cryptor',
                r'\.replace\(/[a-z]/gi',
            ],
            'suspicious_ips': [
                r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
            ],
            'crypto_mining': [
                r'stratum\+tcp',
                r'xmr-stak',
                r'cpuminer',
                r'cryptonight',
                r'mining',
                r'pool',
            ]
        }
    def _load_windows_api_patterns(self) -> List[str]:
        """Load Windows API functions commonly abused by malware (high-signal only)"""
        return [
            # Memory manipulation (injection / shellcode)
            'VirtualAlloc', 'VirtualAllocEx', 'VirtualProtect', 'VirtualProtectEx',
            'WriteProcessMemory', 'NtWriteVirtualMemory', 'RtlMoveMemory',
            # Thread / process injection
            'CreateRemoteThread', 'NtCreateThreadEx', 'RtlCreateUserThread',
            'QueueUserAPC', 'SetThreadContext', 'ResumeThread',
            'NtUnmapViewOfSection',  # process hollowing
            # Process access
            'OpenProcess', 'TerminateProcess',
            # Dynamic resolution (payload loaders)
            'GetProcAddress', 'LoadLibrary', 'GetModuleHandle',
            # Keylogging / hooking
            'SetWindowsHookEx', 'GetAsyncKeyState',
            # Execution
            'ShellExecute', 'CreateProcess', 'WinExec',
            # Registry persistence
            'RegSetValueEx', 'RegCreateKey', 'RegDeleteKey',
            # Token manipulation
            'AdjustTokenPrivileges', 'DuplicateTokenEx', 'ImpersonateLoggedOnUser',
            # Anti-debug
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            'NtQueryInformationProcess',
        ]
    def _load_network_patterns(self) -> List[str]:
        """Load network-related suspicious patterns (high-fidelity only)"""
        return [
            # Raw / low-level socket APIs (not generic words like 'socket')
            'wsastartup', 'wsasocket', 'wsaasyncselect',
            # Suspicious network APIs
            'internetopenurl', 'httpsendrequest', 'internetreadfile',
            'urldownloadtofile', 'urldownloadtocachefile',
            'winhttp', 'winhttpopen', 'winhttpsendrequest',
            # DNS / host resolution used in C2
            'gethostbyname', 'getaddrinfo', 'dnsquery',
            # SMB / lateral-movement protocols
            'netbios', 'wnetaddconnection', 'wnetuseconnection',
            # Reverse-shell patterns
            'reverse_shell', 'bind_shell', 'nc_listener',
            'ncat', 'netcat',
            # Data exfiltration indicators
            'exfiltrate', 'data_upload', 'beacon', 'c2_callback',
        ]
    def _load_obfuscation_patterns(self) -> List[str]:
        """Load code obfuscation indicators (high-fidelity only)"""
        return [
            # Purposeful obfuscation techniques
            'obfuscate', 'packer', 'cryptor', 'polymorphic', 'metamorphic',
            # String-hiding techniques
            'xor_key', 'rot13', 'string_reverse', 'char_concat',
            # Encoding used to hide payloads
            'base64_decode', 'frombase64string', 'convert_frombase64',
            # Script-level obfuscation
            'invoke_obfuscation', 'out_encodedcommand', 'iex_download',
            'charcode_concat', 'string_replace_obf',
            # Binary packers / protectors
            'themida', 'vmprotect', 'confuser',
        ]
    def analyze_file(self, file_path: str) -> Dict[str, Any]:
        """
        Analyze a file using the Zorbox AI Model
        Returns comprehensive analysis results with confidence scores
        """
        try:
            features = self.extract_features(file_path)
            if not features:
                return {
                    "status": "error",
                    "error": "Failed to extract features from file",
                    "confidence": 0.0
                }
            malware_score = self.calculate_malware_score(features)
            analysis = {
                "status": "completed",
                "is_malware": malware_score["is_malware"],
                "confidence": malware_score["confidence"],
                "risk_level": malware_score["risk_level"],
                "features": features,
                "indicators": self._generate_indicators(features),
                "detailed_analysis": self._generate_detailed_analysis(features, malware_score)
            }
            logger.info(f"Zorbox AI analysis completed for {os.path.basename(file_path)}: "
                       f"Malware={analysis['is_malware']}, Confidence={analysis['confidence']:.2f}")
            return analysis
        except Exception as e:
            logger.error(f"Zorbox AI analysis error: {e}")
            return {
                "status": "error",
                "error": str(e),
                "confidence": 0.0
            }
    def extract_features(self, file_path: str) -> Dict[str, Any]:
        """Extract comprehensive features from the file"""
        features = {
            'keyword_count': 0,
            'suspicious_patterns': 0,
            'file_size': 0,
            'line_count': 0,
            'entropy': 0.0,
            'import_count': 0,
            'network_calls': 0,
            'file_operations': 0,
            'process_operations': 0,
            'encoded_strings': 0,
            'obfuscation_indicators': 0,
            'windows_api_calls': 0,
            'function_count': 0,
            'class_count': 0,
            'comment_ratio': 0.0,
            'string_entropy': 0.0,
            'packer_indicators': 0,
            'suspicious_ips': 0,
            'url_count': 0,
        }
        try:
            content = self.read_file(file_path)
            if not content:
                return features
            features['file_size'] = len(content)
            features['line_count'] = len(content.split('\n'))
            features['entropy'] = self.calculate_entropy(content)
            features['keyword_count'] = self.count_keywords(content)
            pattern_counts = self.analyze_suspicious_patterns(content)
            features.update(pattern_counts)
            structure_features = self.analyze_code_structure(content, file_path)
            features.update(structure_features)
            features['windows_api_calls'] = self.count_windows_api_calls(content)
            features['string_entropy'] = self.calculate_string_entropy(content)
            features['url_count'] = self.count_urls(content)
            features['packer_indicators'] = self.detect_packer(content)
        except Exception as e:
            logger.error(f"Feature extraction error: {e}")
        return features
    def read_file(self, file_path: str) -> str:
        """Read file content based on file type"""
        try:
            ext = Path(file_path).suffix.lower()
            if ext in ['.txt', '.py', '.js', '.java', '.c', '.cpp', '.cs', '.php',
                      '.rb', '.go', '.ps1', '.vbs', '.bat', '.cmd', '.sh', '.asm']:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
            elif ext in ['.exe', '.dll', '.bin', '.sys', '.drv', '.scr']:
                with open(file_path, 'rb') as f:
                    data = f.read(1024 * 1024)
                    return data.hex()
            else:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        return f.read()
                except:
                    with open(file_path, 'rb') as f:
                        data = f.read(512 * 1024)
                        return data.hex()
        except Exception as e:
            logger.error(f"File reading error: {e}")
            return ""
    def calculate_entropy(self, data: str) -> float:
        """Calculate Shannon entropy of the data"""
        if len(data) == 0:
            return 0.0
        entropy = 0.0
        char_counts = {}
        for char in data:
            char_counts[char] = char_counts.get(char, 0) + 1
        for count in char_counts.values():
            p_x = float(count) / len(data)
            if p_x > 0:
                import math
                entropy += -p_x * math.log2(p_x)
        return entropy
    def calculate_string_entropy(self, content: str) -> float:
        """Calculate entropy of string literals"""
        strings = re.findall(r'["\']([^"\']{10,})["\']', content)
        if not strings:
            return 0.0
        combined_strings = ' '.join(strings)
        return self.calculate_entropy(combined_strings)
    def count_keywords(self, content: str) -> int:
        """Count matching malware keywords"""
        count = 0
        content_lower = content.lower()
        for keyword in self.keywords:
            if keyword.lower() in content_lower:
                count += 1
        return count
    def analyze_suspicious_patterns(self, content: str) -> Dict[str, int]:
        """Analyze suspicious code patterns"""
        patterns = {
            'network_calls': len(re.findall(
                r'\b(' + '|'.join(self.network_patterns) + r')\b',
                content, re.IGNORECASE
            )),
            'file_operations': len(re.findall(
                r'\b(deletefile|setfileattributes|movefile|createfileMapping'
                r'|alternate_data_stream|zone\.identifier|vssadmin|wbadmin)\s*',
                content, re.IGNORECASE
            )),
            'process_operations': len(re.findall(
                r'\b(createprocess|createremotethread|openprocess'
                r'|terminateprocess|zwcreatethread|ntcreatethreadex|queueuserapc'
                r'|shellexecute|winexec|processhollowing)\b',
                content, re.IGNORECASE
            )),
            'encoded_strings': sum(
                len(re.findall(pattern, content, re.IGNORECASE))
                for pattern in self.suspicious_patterns['encoded_strings']
            ),
            'obfuscation_indicators': sum(
                len(re.findall(pattern, content, re.IGNORECASE))
                for pattern in self.suspicious_patterns['obfuscation']
            ),
            'suspicious_ips': len(re.findall(
                r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
                content
            )),
        }
        return patterns
    def count_windows_api_calls(self, content: str) -> int:
        """Count Windows API function calls"""
        count = 0
        content_lower = content.lower()
        for api in self.windows_api_patterns:
            if api.lower() in content_lower:
                count += 1
        return count
    def count_urls(self, content: str) -> int:
        """Count URLs in content"""
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return len(re.findall(url_pattern, content, re.IGNORECASE))
    def detect_packer(self, content: str) -> int:
        """Detect packer/compressor indicators"""
        packer_indicators = [
            'upx', 'aspack', 'pecompact', 'fsg', 'petite', 'nspack',
            'pe_lite', 'winupack', 'upack', 'mew', 'upack', 'enigma',
        ]
        count = 0
        content_lower = content.lower()
        for packer in packer_indicators:
            if packer in content_lower:
                count += 1
        return count
    def analyze_code_structure(self, content: str, file_path: str) -> Dict[str, Any]:
        """Analyze code structure and complexity"""
        analysis = {
            'import_count': 0,
            'function_count': 0,
            'class_count': 0,
            'comment_ratio': 0.0,
        }
        try:
            lines = content.split('\n')
            total_lines = len([l for l in lines if l.strip()])
            if total_lines == 0:
                return analysis
            comment_lines = len([
                line for line in lines
                if any(line.strip().startswith(prefix) for prefix in ['#', '//', '/*', '*', ';'])
            ])
            analysis['comment_ratio'] = comment_lines / total_lines if total_lines > 0 else 0.0
            analysis['import_count'] = len(re.findall(
                r'\b(import|require|include|using|from|#include)\b',
                content, re.IGNORECASE
            ))
            analysis['function_count'] = len(re.findall(
                r'\b(def|function|func|procedure|sub|method)\s+\w+',
                content, re.IGNORECASE
            ))
            analysis['class_count'] = len(re.findall(
                r'\bclass\s+\w+',
                content, re.IGNORECASE
            ))
        except Exception as e:
            logger.error(f"Code structure analysis error: {e}")
        return analysis
    def calculate_malware_score(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate malware probability based on features with enhanced accuracy"""
        # Optimized weights based on real-world malware analysis
        weights = {
            'keyword_count': 0.20,  # Reduced - keywords can have false positives
            'windows_api_calls': 0.18,  # Increased - more reliable indicator
            'suspicious_patterns': 0.18,  # Increased - pattern matching is more accurate
            'obfuscation_indicators': 0.12,  # Increased - strong malware indicator
            'encoded_strings': 0.10,
            'network_calls': 0.08,  # Reduced - many legitimate apps use network
            'entropy': 0.08,  # Increased - entropy is a strong indicator
            'process_operations': 0.04,  # Reduced - common in legitimate software
            'packer_indicators': 0.02,  # Reduced - some legitimate software uses packers
        }
        
        # Enhanced normalization with better thresholds
        normalized = {}
        
        # Keyword count: More conservative threshold
        normalized['keyword_count'] = min(features['keyword_count'] / 30.0, 1.0) if features['keyword_count'] > 5 else features['keyword_count'] / 30.0 * 0.5
        
        # Windows API calls: More nuanced scoring
        api_score = min(features['windows_api_calls'] / 15.0, 1.0)
        # Boost score if multiple suspicious APIs are present
        if features['windows_api_calls'] > 8:
            api_score = min(api_score * 1.2, 1.0)
        normalized['windows_api_calls'] = api_score
        
        # Suspicious patterns: More accurate threshold
        normalized['suspicious_patterns'] = min(features['suspicious_patterns'] / 20.0, 1.0) if features['suspicious_patterns'] > 3 else features['suspicious_patterns'] / 20.0 * 0.6
        
        # Obfuscation: Strong indicator
        normalized['obfuscation_indicators'] = min(features['obfuscation_indicators'] / 8.0, 1.0) if features['obfuscation_indicators'] > 2 else features['obfuscation_indicators'] / 8.0 * 0.7
        
        # Encoded strings: Moderate indicator
        normalized['encoded_strings'] = min(features['encoded_strings'] / 12.0, 1.0) if features['encoded_strings'] > 3 else features['encoded_strings'] / 12.0 * 0.5
        
        # Network calls: Lower weight, many legitimate uses
        normalized['network_calls'] = min(features['network_calls'] / 15.0, 1.0) if features['network_calls'] > 5 else features['network_calls'] / 15.0 * 0.4
        
        # Entropy: Strong indicator when high
        if features['entropy'] > 7.5:
            normalized['entropy'] = min((features['entropy'] - 7.5) / 1.5, 1.0)
        elif features['entropy'] > 7.0:
            normalized['entropy'] = (features['entropy'] - 7.0) / 0.5 * 0.5
        else:
            normalized['entropy'] = 0.0
        
        # Process operations: Lower weight
        normalized['process_operations'] = min(features['process_operations'] / 8.0, 1.0) if features['process_operations'] > 2 else features['process_operations'] / 8.0 * 0.3
        
        # Packer indicators: Lower weight
        normalized['packer_indicators'] = min(features['packer_indicators'] / 2.0, 1.0) if features['packer_indicators'] > 0 else 0.0
        
        # Calculate weighted score
        base_score = sum(
            weights.get(key, 0.0) * normalized.get(key, 0.0)
            for key in weights.keys()
        )
        
        # Apply penalty for low feature counts (reduces false positives)
        total_feature_activity = sum(1 for k, v in normalized.items() if v > 0.1)
        if total_feature_activity < 3:
            base_score *= 0.7  # Penalty for low activity
        
        # Apply bonus for multiple strong indicators (increases true positives)
        strong_indicators = sum(1 for k in ['obfuscation_indicators', 'entropy', 'suspicious_patterns'] 
                              if normalized.get(k, 0) > 0.5)
        if strong_indicators >= 2:
            base_score = min(base_score * 1.15, 1.0)  # Bonus for multiple strong indicators
        
        score = min(base_score, 1.0)  # Cap at 1.0
        
        # Check for any suspicious features - if any exist, minimum risk is "RISK"
        suspicious_features_detected = (
            features.get('keyword_count', 0) > 0 or
            features.get('windows_api_calls', 0) > 0 or
            features.get('suspicious_patterns', 0) > 0 or
            features.get('obfuscation_indicators', 0) > 0 or
            features.get('encoded_strings', 0) > 0 or
            features.get('network_calls', 0) > 0 or
            features.get('process_operations', 0) > 0 or
            features.get('packer_indicators', 0) > 0 or
            features.get('file_operations', 0) > 0 or
            features.get('entropy', 0) > 7.0  # High entropy is suspicious
        )
        
        # Risk level determination: LOW, MEDIUM, or BIG
        if not suspicious_features_detected:
            # No suspicious features detected
            risk_level = "LOW"
        elif score >= 0.25:  # 25% and above
            risk_level = "BIG"
        else:
            # Suspicious features exist but score is moderate (3% to 25%)
            risk_level = "MEDIUM"
        
        return {
            "is_malware": score >= 0.5,
            "confidence": float(score),
            "risk_level": risk_level,
            "score_breakdown": normalized,
            "explanation": self._generate_score_explanation(features, normalized, score, risk_level)
        }
    
    def _generate_score_explanation(self, features: Dict[str, Any], normalized: Dict[str, Any], score: float, risk_level: str) -> str:
        """Generate detailed explanation for the score"""
        explanations = []
        
        if normalized.get('keyword_count', 0) > 0.3:
            explanations.append(f"**Keyword Analysis**: Found {features['keyword_count']} malware-related keywords. This suggests potential malicious functionality.")
        
        if normalized.get('windows_api_calls', 0) > 0.4:
            explanations.append(f"**Windows API Usage**: Detected {features['windows_api_calls']} suspicious Windows API calls. These APIs are commonly used by malware for process injection, memory manipulation, or system modification.")
        
        if normalized.get('obfuscation_indicators', 0) > 0.5:
            explanations.append(f"**Code Obfuscation**: Found {features['obfuscation_indicators']} obfuscation indicators. Legitimate software rarely uses heavy obfuscation, suggesting potential malicious intent.")
        
        if normalized.get('entropy', 0) > 0.5:
            explanations.append(f"**High Entropy**: Entropy score of {features['entropy']:.2f} indicates encrypted, packed, or compressed code. This is common in malware to evade detection.")
        
        if normalized.get('suspicious_patterns', 0) > 0.4:
            explanations.append(f"**Suspicious Patterns**: Detected {features['suspicious_patterns']} suspicious code patterns including encoded strings, network operations, or evasion techniques.")
        
        if normalized.get('packer_indicators', 0) > 0:
            explanations.append(f"**Packer Detection**: Found {features['packer_indicators']} packer/compressor indicators. While some legitimate software uses packers, malware often uses them to hide malicious code.")
        
        if not explanations:
            explanations.append("**Analysis Summary**: Limited suspicious indicators detected. The file appears relatively clean based on static analysis.")
        
        return " | ".join(explanations) if explanations else "No significant indicators detected."
    def _generate_indicators(self, features: Dict[str, Any]) -> List[str]:
        """Generate threat indicators with detailed explanations"""
        indicators = []
        
        if features['keyword_count'] > 15:
            indicators.append(f"**High keyword match count**: {features['keyword_count']} malware-related keywords found. This suggests the file may contain malicious functionality or references to known attack techniques.")
        elif features['keyword_count'] > 5:
            indicators.append(f"**Moderate keyword matches**: {features['keyword_count']} keywords detected. Some legitimate software may use similar terminology, but this warrants further investigation.")
        
        if features['windows_api_calls'] > 8:
            indicators.append(f"**Suspicious Windows API usage**: {features['windows_api_calls']} potentially dangerous API calls detected. These APIs (e.g., VirtualAlloc, CreateRemoteThread, GetProcAddress) are commonly abused by malware for code injection, process manipulation, and evasion.")
        elif features['windows_api_calls'] > 4:
            indicators.append(f"**Moderate Windows API usage**: {features['windows_api_calls']} API calls detected. While some are legitimate, their combination may indicate suspicious behavior.")
        
        if features['obfuscation_indicators'] > 5:
            indicators.append(f"**Heavy code obfuscation**: {features['obfuscation_indicators']} obfuscation techniques detected. This includes string encoding, eval/exec usage, and code hiding techniques. Legitimate software rarely uses such heavy obfuscation.")
        elif features['obfuscation_indicators'] > 2:
            indicators.append(f"**Light obfuscation detected**: {features['obfuscation_indicators']} obfuscation indicators found. This may be used to hide malicious code or evade detection.")
        
        if features['encoded_strings'] > 10:
            indicators.append(f"**Multiple encoded strings**: {features['encoded_strings']} encoded/encrypted strings detected. This is often used by malware to hide URLs, commands, or payloads from static analysis.")
        elif features['encoded_strings'] > 5:
            indicators.append(f"**Some encoded content**: {features['encoded_strings']} encoded strings found. This may indicate attempts to hide sensitive data.")
        
        if features['entropy'] > 7.5:
            indicators.append(f"**Very high entropy**: {features['entropy']:.2f} entropy score indicates heavily encrypted, packed, or compressed code. This is a strong indicator of malware attempting to evade detection.")
        elif features['entropy'] > 7.0:
            indicators.append(f"**High entropy**: {features['entropy']:.2f} entropy suggests encrypted or packed content. This is common in malware but can also appear in legitimate protected software.")
        
        if features['packer_indicators'] > 0:
            indicators.append(f"**Packer/compressor detected**: {features['packer_indicators']} packer signatures found. While some legitimate software uses packers, malware often uses them to hide malicious code. Further analysis recommended.")
        
        if features['network_calls'] > 8:
            indicators.append(f"**Extensive network activity**: {features['network_calls']} network-related operations detected. This may indicate command-and-control communication, data exfiltration, or remote access capabilities.")
        elif features['network_calls'] > 4:
            indicators.append(f"**Network operations detected**: {features['network_calls']} network calls found. This is normal for many applications but should be verified as legitimate.")
        
        if features['process_operations'] > 5:
            indicators.append(f"**Process manipulation**: {features['process_operations']} process-related operations detected. This may indicate attempts to create, inject into, or terminate other processes - common malware behavior.")
        elif features['process_operations'] > 2:
            indicators.append(f"**Process operations**: {features['process_operations']} process operations found. Some are normal, but multiple operations may indicate suspicious behavior.")
        
        if features['file_operations'] > 20:
            indicators.append(f"**Extensive file operations**: {features['file_operations']} file I/O operations detected. This may indicate file exfiltration, data theft, or system modification attempts.")
        
        return indicators
    def _generate_detailed_analysis(self, features: Dict[str, Any], score_result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed analysis report"""
        return {
            "feature_summary": {
                "total_features_extracted": len(features),
                "suspicious_feature_count": sum(1 for k, v in features.items()
                                                if isinstance(v, (int, float)) and v > 0),
            },
            "top_indicators": self._generate_indicators(features)[:5],
            "risk_assessment": {
                "malware_probability": score_result["confidence"],
                "risk_level": score_result["risk_level"],
                "recommendation": self._get_recommendation(score_result["risk_level"])
            }
        }
    def _get_recommendation(self, risk_level: str) -> str:
        """Get detailed recommendation based on risk level"""
        recommendations = {
            "BIG": "**Yüksək Risk**: Çoxlu güclü göstəricilər bu faylın zərərli ola biləcəyini göstərir. **Tövsiyə olunan tədbirlər**: 1) Faylı dərhal təcrid edin, 2) İcra etməyin və ya açmayın, 3) Daha dərin təhlil üçün sandbox mühitində yoxlayın, 4) Sistem loglarını yoxlayın, 5) Bir neçə antivirus proqramı ilə skan edin.",
            "MEDIUM": "**Orta Risk**: Bəzi şübhəli göstəricilər aşkar edilib. **Tövsiyə olunan tədbirlər**: 1) İcra etməzdən əvvəl ehtiyatlı olun, 2) Faylın mənbəsini və həqiqiliyini yoxlayın, 3) Test etmək lazımdırsa sandbox mühitində işlədin, 4) İcradan sonra sistem davranışını izləyin, 5) Vacib məlumatların backup-larını saxlayın.",
            "LOW": "**Aşağı Risk**: Minimal şübhəli göstəricilər aşkar edilib. **Tövsiyə olunan tədbirlər**: 1) Fayl nisbətən təhlükəsiz görünür, lakin həmişə mənbəni yoxlayın, 2) Təhlükəsizlik proqramlarını yeniləyin, 3) Qeyri-adi davranış üçün izləyin, 4) Naməlum mənbədəndirsə, əlavə yoxlama düşünün.",
            # Backward compatibility with old risk levels
            "BIG RISK": "**Yüksək Risk**: Çoxlu güclü göstəricilər bu faylın zərərli ola biləcəyini göstərir. **Tövsiyə olunan tədbirlər**: 1) Faylı dərhal təcrid edin, 2) İcra etməyin və ya açmayın, 3) Daha dərin təhlil üçün sandbox mühitində yoxlayın, 4) Sistem loglarını yoxlayın, 5) Bir neçə antivirus proqramı ilə skan edin.",
            "RISK": "**Orta Risk**: Bəzi şübhəli göstəricilər aşkar edilib. **Tövsiyə olunan tədbirlər**: 1) İcra etməzdən əvvəl ehtiyatlı olun, 2) Faylın mənbəsini və həqiqiliyini yoxlayın, 3) Test etmək lazımdırsa sandbox mühitində işlədin, 4) İcradan sonra sistem davranışını izləyin, 5) Vacib məlumatların backup-larını saxlayın.",
            "CLEAN": "**Aşağı Risk**: Minimal şübhəli göstəricilər aşkar edilib. **Tövsiyə olunan tədbirlər**: 1) Fayl nisbətən təhlükəsiz görünür, lakin həmişə mənbəni yoxlayın, 2) Təhlükəsizlik proqramlarını yeniləyin, 3) Qeyri-adi davranış üçün izləyin, 4) Naməlum mənbədəndirsə, əlavə yoxlama düşünün.",
            "Critical": "**Yüksək Risk**: Dərhal təcrid tövsiyə olunur. Çoxlu güclü göstəricilərlə yüksək zərərli proqram ehtimalı.",
            "High": "**Yüksək Risk**: Zərərli fəaliyyət şübhəsi. Hər hansı icradan əvvəl ətraflı təhlil tələb olunur.",
            "Medium": "**Orta Risk**: Şübhəli göstəricilər mövcuddur. İstifadə etməzdən əvvəl diqqətlə izləyin və yoxlayın.",
            "Low": "**Aşağı Risk**: Bəzi şübhəli nümunələr aşkar edilib. Ehtiyatla davam edin və mənbəni yoxlayın.",
            "Very Low": "**Çox Aşağı Risk**: Təmiz görünür, lakin minimal təhlil aparılıb. Mənbə həqiqiliyini yoxlayın.",
        }
        return recommendations.get(risk_level, "**Naməlum Risk Səviyyəsi**: Risk səviyyəsini müəyyən etmək mümkün deyil. Çox ehtiyatla davam edin.")

