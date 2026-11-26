import os
import json
import requests
import time
import logging
from typing import Dict, Any, List, Optional

try:
    from cape_integration import CapeClient
except ImportError:
    CapeClient = None

logger = logging.getLogger(__name__)

# --- Sandbox Wrappers (Simulated/Real) ---

class CuckooSandbox:
    def __init__(self, base_url: str = "http://localhost:8090", enabled: bool = False):
        self.base_url = os.getenv("CUCKOO_URL", base_url)
        self.enabled = os.getenv("CUCKOO_ENABLED", str(enabled)).lower() == 'true'
        logger.info(f"Cuckoo Sandbox initialized. Enabled: {self.enabled}, URL: {self.base_url}")

    def analyze(self, file_path: str) -> Dict[str, Any]:
        if not self.enabled:
            return self._simulate_analysis("Cuckoo Sandbox", file_path)
        
        try:
            with open(file_path, "rb") as f:
                files = {"file": (os.path.basename(file_path), f)}
                response = requests.post(f"{self.base_url}/tasks/create/file", files=files, timeout=60)
            response.raise_for_status()
            task_id = response.json()["task_id"]
            logger.info(f"Cuckoo task {task_id} created for {file_path}")

            # Poll for results (simplified)
            for _ in range(10): # Max 10 polls, 5s each = 50s wait
                time.sleep(5)
                status_response = requests.get(f"{self.base_url}/tasks/view/{task_id}", timeout=30)
                status_response.raise_for_status()
                if status_response.json()["task"]["status"] == "reported":
                    report_response = requests.get(f"{self.base_url}/tasks/report/{task_id}", timeout=120)
                    report_response.raise_for_status()
                    logger.info(f"Cuckoo task {task_id} report received.")
                    return {"cuckoo_report": report_response.json(), "status": "completed"}
            
            logger.warning(f"Cuckoo task {task_id} timed out for {file_path}")
            return {"status": "timeout", "error": "Cuckoo analysis timed out"}
        except requests.exceptions.RequestException as e:
            logger.error(f"Cuckoo Sandbox API error: {e}")
            return {"status": "error", "error": str(e)}
        except Exception as e:
            logger.error(f"Cuckoo Sandbox unexpected error: {e}")
            return {"status": "error", "error": str(e)}

    def _simulate_analysis(self, sandbox_name: str, file_path: str) -> Dict[str, Any]:
        logger.info(f"Simulating {sandbox_name} analysis for {file_path}")
        filename = os.path.basename(file_path)
        
        # Simulate different risk levels based on filename or random
        if "malware" in filename.lower() or "virus" in filename.lower():
            risk_level = "High"
            threats = ["Simulated malware behavior", "Suspicious API calls (simulated)"]
            score = 75
        elif "suspicious" in filename.lower():
            risk_level = "Medium"
            threats = ["Simulated suspicious activity"]
            score = 50
        else:
            risk_level = "Low"
            threats = []
            score = 20

        return {
            "status": "simulated",
            "sandbox_name": sandbox_name,
            "risk_level": risk_level,
            "score": score,
            "threats": threats,
            "simulated_data": {
                "processes": [{"name": "cmd.exe", "pid": 1234, "calls": 50}],
                "network": [{"destination": "8.8.8.8", "port": 53, "protocol": "udp"}],
                "registry": [{"key": "HKCU\\Software\\Microsoft", "action": "read"}],
            }
        }

class CAPEv2Sandbox(CuckooSandbox): # CAPEv2 is a fork of Cuckoo, so reuse logic
    def __init__(self, base_url: str = "http://localhost:8000", enabled: bool = False):
        orchestrator_flag = os.getenv("CAPE_ORCHESTRATOR_ENABLED")
        if orchestrator_flag is not None:
            resolved_enabled = orchestrator_flag.lower() == 'true'
        else:
            resolved_enabled = os.getenv("CAPE_ENABLED", str(enabled)).lower() == 'true'
        resolved_base = os.getenv("CAPE_ORCHESTRATOR_URL", os.getenv("CAPE_URL", base_url))

        super().__init__(base_url=resolved_base, enabled=resolved_enabled)
        self.client: Optional[CapeClient] = None
        if self.enabled and CapeClient:
            try:
                self.client = CapeClient(base_url=self.base_url, enabled=True)
            except Exception as exc:
                logger.error(f"Failed to initialize CAPE client for orchestrator: {exc}")
                self.client = None

        logger.info(f"CAPEv2 Sandbox initialized. Enabled: {self.enabled}, URL: {self.base_url}")
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        if not self.enabled or not self.client:
            return self._simulate_analysis("CAPEv2 Sandbox", file_path)

        try:
            logger.info(f"Running CAPE orchestrator analysis for {file_path}")
            result = self.client.analyze_file(file_path, description="Sandbox Orchestrator run")
            if result.get("status") != "completed":
                return result
            # Provide minimal compatibility fields for aggregator
            result.setdefault("threats", [])
            result.setdefault("score", result.get("score", 0))
            return result
        except Exception as exc:
            logger.error(f"CAPE orchestrator error: {exc}")
            return {"status": "error", "error": str(exc)}

class StrelkaSandbox:
    """Strelka file scanning integration with real API support"""
    def __init__(self, api_base: str = None, api_key: str = None, enabled: bool = True):
        self.api_base = api_base or os.getenv("STRELKA_API_BASE", "http://localhost:9980/api/strelka")
        self.api_key = api_key or os.getenv("STRELKA_API_KEY", "")
        # Default enabled=True, can be disabled via environment variable
        env_enabled = os.getenv("STRELKA_ENABLED", "true").lower()
        self.enabled = enabled if enabled is not None else (env_enabled == 'true')
        self.disable_reason: Optional[str] = None
        
        self.headers = {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        
        logger.info(f"Strelka Sandbox initialized. Enabled: {self.enabled}, URL: {self.api_base}")
    def _disable_integration(self, reason: str):
        if not reason:
            reason = "Strelka integration disabled"
        if not self.disable_reason:
            self.disable_reason = reason
        if self.enabled:
            self.enabled = False
            logger.warning(f"Disabling Strelka integration: {reason}")

    def _make_request(self, method: str, url: str, **kwargs) -> Optional[Dict[str, Any]]:
        """Make HTTP request to Strelka API"""
        try:
            logger.debug(f"Making {method} request to {url}")
            response = requests.request(method, url, headers=self.headers, timeout=30, **kwargs)
            response.raise_for_status()
            if response.status_code == 204 or not response.content:
                logger.debug(f"Empty response from {url}")
                return {}
            json_data = response.json()
            logger.debug(f"Response from {url}: {str(json_data)[:200]}")
            return json_data
        except requests.exceptions.HTTPError as e:
            error_text = e.response.text if e.response else "No response"
            logger.error(f"HTTP Error {e.response.status_code if e.response else 'Unknown'} for {url}: {error_text}")
            return None
        except requests.exceptions.RequestException as e:
            logger.error(f"Request Error for {url}: {e}")
            self._disable_integration(f"Cannot reach Strelka API: {e}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error for {url}: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error for {url}: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            return None

    def _upload_file(self, file_path: str, description: str = "") -> Optional[Dict[str, Any]]:
        """Upload file to Strelka"""
        try:
            filename = os.path.basename(file_path)
            with open(file_path, "rb") as f:
                files = {"file": (filename, f)}
                data = {"description": description}
                temp_headers = self.headers.copy()
                temp_headers.pop("Content-Type", None)
                response = requests.post(
                    f"{self.api_base}/upload",
                    files=files,
                    data=data,
                    headers=temp_headers,
                    timeout=300
                )
                response.raise_for_status()
                return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"File upload error: {e}")
            self._disable_integration(f"Unable to upload sample to Strelka: {e}")
            return None
        except Exception as e:
            logger.error(f"File upload error: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            return None

    def _get_scan_by_id(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Get scan result by ID"""
        return self._make_request("GET", f"{self.api_base}/scans/{scan_id}")

    def _wait_for_scan_completion(self, scan_id: str, max_wait: int = 300) -> bool:
        """Wait for scan to complete"""
        logger.info(f"Waiting for Strelka scan {scan_id} to complete (max {max_wait}s)...")
        for i in range(max_wait // 5):
            result = self._get_scan_by_id(scan_id)
            if result and result.get("data"):
                scan_data = result["data"]
                status = scan_data.get("status", "")
                if status == "completed":
                    logger.info(f"Strelka scan {scan_id} completed!")
                    return True
                elif status == "failed":
                    logger.warning(f"Strelka scan {scan_id} failed!")
                    return False
                elif status in ["pending", "processing"]:
                    logger.debug(f"Strelka scan {scan_id} status: {status} ({i * 5 + 5}s)")
            time.sleep(5)
        logger.warning(f"Strelka scan {scan_id} timeout")
        return False

    def analyze(self, file_path: str, description: str = "") -> Dict[str, Any]:
        """Analyze file using Strelka API"""
        if not self.enabled:
            if self.disable_reason:
                return {"status": "disabled", "message": self.disable_reason}
            return self._simulate_strelka_analysis(file_path)
        
        try:
            logger.info(f"Uploading file to Strelka: {file_path}")
            upload_result = self._upload_file(file_path, description)
            
            if not upload_result:
                if not self.enabled and self.disable_reason:
                    return {"status": "disabled", "message": self.disable_reason}
                logger.error("Upload result is None")
                return {"status": "error", "error": "Failed to upload file to Strelka - no response"}
            
            logger.info(f"Upload result keys: {upload_result.keys() if isinstance(upload_result, dict) else 'Not a dict'}")
            logger.debug(f"Upload result sample: {str(upload_result)[:500]}")
            
            # Check multiple possible response formats
            scan_id = None
            scan_data = None
            
            try:
                if isinstance(upload_result, dict):
                    logger.debug(f"Checking upload_result format. Keys: {list(upload_result.keys())}")
                    
                    # Format 2: {"file_id": "...", "response": [...]} - Direct scan results (most common)
                    if "file_id" in upload_result:
                        scan_id = upload_result.get("file_id")
                        logger.info(f"Found file_id: {scan_id}")
                        
                        # Check if response array has scan results
                        response_array = upload_result.get("response", [])
                        if response_array and len(response_array) > 0:
                            logger.info(f"Found response array with {len(response_array)} items")
                            response_item = response_array[0]
                            
                            # Check if scan data exists in response
                            if isinstance(response_item, dict) and "scan" in response_item:
                                logger.info("Found scan data in response array, extracting...")
                                try:
                                    scan_data = self._extract_scan_data_from_response(response_item, upload_result)
                                    logger.info(f"Successfully extracted scan data with {len(scan_data.get('scanners', {}))} scanners")
                                except Exception as extract_error:
                                    logger.warning(f"Error extracting scan data: {extract_error}, will poll for results instead")
                                    scan_data = None
                    
                    # Format 1: {"data": {"id": "..."}}
                    elif "data" in upload_result and isinstance(upload_result["data"], dict):
                        scan_id = upload_result["data"].get("id")
                        scan_data = upload_result["data"]
                        logger.info(f"Found data.id: {scan_id}")
                    
                    # Format 3: {"id": "..."}
                    elif "id" in upload_result:
                        scan_id = upload_result.get("id")
                        logger.info(f"Found id: {scan_id}")
                    
                    # Format 4: Direct scan data (already completed)
                    elif "scanners" in upload_result or "scan" in upload_result:
                        scan_id = upload_result.get("file_id") or upload_result.get("id") or "direct_result"
                        scan_data = upload_result
                        logger.info(f"Found direct scan data, scan_id: {scan_id}")
            except Exception as format_error:
                logger.error(f"Error checking upload_result format: {format_error}")
                import traceback
                logger.error(f"Traceback: {traceback.format_exc()}")
            
            # If we have scan_data directly from upload, process it
            if scan_data:
                logger.info(f"Processing scan data directly from upload for scan_id: {scan_id}")
                try:
                    return self._process_strelka_results(scan_data)
                except Exception as process_error:
                    logger.error(f"Error processing scan data: {process_error}, will poll for results instead")
                    scan_data = None
            
            # If we have scan_id but no data yet, poll for results
            if scan_id:
                logger.info(f"Strelka scan ID: {scan_id}, polling for results...")
                
                # Try to get results immediately first (might be ready)
                immediate_result = self._get_scan_by_id(scan_id)
                if immediate_result:
                    if isinstance(immediate_result, dict):
                        if immediate_result.get("data") and isinstance(immediate_result["data"], dict):
                            logger.info("Found scan results immediately")
                            return self._process_strelka_results(immediate_result["data"])
                        elif "scan" in immediate_result or "scanners" in immediate_result:
                            logger.info("Found scan results in immediate response")
                            return self._process_strelka_results(immediate_result)
                
                # If not ready, wait for completion
                logger.info(f"Scan not ready, waiting for completion (max 300s)...")
                if not self._wait_for_scan_completion(scan_id):
                    return {"status": "timeout", "error": "Strelka scan timed out", "scan_id": scan_id}
                
                scan_result = self._get_scan_by_id(scan_id)
                logger.info(f"Scan result keys: {scan_result.keys() if isinstance(scan_result, dict) else 'Not a dict'}")
                
                if scan_result:
                    if isinstance(scan_result, dict):
                        if scan_result.get("data") and isinstance(scan_result["data"], dict):
                            return self._process_strelka_results(scan_result["data"])
                        elif "scan" in scan_result or "scanners" in scan_result:
                            return self._process_strelka_results(scan_result)
                        elif "response" in scan_result:
                            # Response format in get_scan result
                            response_array = scan_result.get("response", [])
                            if response_array and len(response_array) > 0:
                                try:
                                    scan_data = self._extract_scan_data_from_response(response_array[0], scan_result)
                                    return self._process_strelka_results(scan_data)
                                except Exception as e:
                                    logger.error(f"Error extracting from response: {e}")
                
                return {"status": "error", "error": "Could not retrieve scan results after polling"}
            
            # No scan_id found
            logger.error(f"Could not extract scan_id from upload_result. Response keys: {upload_result.keys() if isinstance(upload_result, dict) else 'Not a dict'}")
            logger.error(f"Full upload_result: {str(upload_result)[:1000]}")
            return {"status": "error", "error": f"Could not get scan ID from Strelka. Response format not recognized."}
        except Exception as e:
            logger.error(f"Strelka analysis error: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            return {"status": "error", "error": str(e)}

    def _extract_scan_data_from_response(self, response_item: Dict[str, Any], meta_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract scan data from Strelka response array format"""
        try:
            # Get filename from multiple possible locations
            filename = "Unknown"
            if "file" in response_item and isinstance(response_item["file"], dict):
                filename = response_item["file"].get("name", filename)
            if filename == "Unknown" and "meta" in meta_data:
                filename = meta_data["meta"].get("filename", filename)
            
            # Get request info for timestamp
            request_info = response_item.get("request", {})
            timestamp = ""
            if "time" in request_info:
                timestamp = str(request_info["time"])
            
            result = {
                "filename": filename,
                "id": meta_data.get("file_id", request_info.get("id", "")),
                "timestamp": timestamp,
                "scanners": {},
                "events": [],
                "scan": response_item.get("scan", {}),
                "insights": response_item.get("insights", [])
            }
            
            # Extract scanner results from scan object
            scan = response_item.get("scan", {})
            if not scan:
                logger.warning("No 'scan' object found in response_item")
                return result
            
            scanners = {}
            
            # Common scanners in Strelka
            scanner_mapping = {
                "clamav": "ClamAV",
                "yara": "YARA",
                "hash": "Hash",
                "entropy": "Entropy",
                "url": "URL",
                "tlsh": "TLSH",
                "header": "Header",
                "footer": "Footer"
            }
            
            for key, scanner_name in scanner_mapping.items():
                if key in scan:
                    scanner_result = scan[key]
                    if not isinstance(scanner_result, dict):
                        continue
                    
                    infected = False
                    threat = None
                    
                    # Check for infection indicators
                    if key == "clamav":
                        infected_files = scanner_result.get("Infected files", "0")
                        # Handle both string and int formats
                        if str(infected_files).strip() != "0" and int(str(infected_files).strip() or "0") > 0:
                            infected = True
                            threat = f"ClamAV: {infected_files} infected file(s)"
                    
                    elif key == "yara":
                        rules_loaded = scanner_result.get("rules_loaded", 0)
                        flags = scanner_result.get("flags", [])
                        # Check if there are positive YARA matches (not just errors)
                        if rules_loaded > 0:
                            # Check for actual matches, not just load errors
                            match_flags = [f for f in flags if "match" in str(f).lower() and "error" not in str(f).lower()]
                            if match_flags:
                                infected = True
                                threat = "YARA: Pattern matches detected"
                    
                    scanners[scanner_name] = {
                        "infected": infected,
                        "threat": threat,
                        "scan_result": scanner_result
                    }
            
            result["scanners"] = scanners
            
            # Extract insights as events
            insights = response_item.get("insights", [])
            if insights:
                result["events"].extend([{"type": "insight", "message": insight} for insight in insights])
            
            # Extract YARA events/rules if available
            yara_scan = scan.get("yara", {})
            if yara_scan:
                # YARA matches might be in a different format
                if "matches" in yara_scan:
                    matches = yara_scan.get("matches", [])
                    if isinstance(matches, list):
                        result["events"].extend([{"type": "yara", "rule": match.get("rule", "Unknown") if isinstance(match, dict) else str(match)} for match in matches])
                elif "rules_matched" in yara_scan:
                    rules = yara_scan.get("rules_matched", [])
                    if isinstance(rules, list):
                        result["events"].extend([{"type": "yara", "rule": rule if isinstance(rule, str) else str(rule)} for rule in rules])
            
            logger.info(f"Extracted scan data: {len(scanners)} scanners, {len(result['events'])} events")
            return result
            
        except Exception as e:
            logger.error(f"Error in _extract_scan_data_from_response: {e}")
            import traceback
            logger.error(f"Traceback: {traceback.format_exc()}")
            # Return minimal result to avoid breaking the flow
            return {
                "filename": "Unknown",
                "id": meta_data.get("file_id", ""),
                "timestamp": "",
                "scanners": {},
                "events": [],
                "scan": {},
                "insights": []
            }
    
    def _process_strelka_results(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process Strelka scan results into standardized format"""
        logger.info(f"Processing Strelka results. Scan data keys: {scan_data.keys() if isinstance(scan_data, dict) else 'Not a dict'}")
        logger.debug(f"Scan data sample: {str(scan_data)[:500]}")
        
        result = {
            "status": "completed",
            "strelka_data": scan_data,
            "filename": scan_data.get("filename", "Unknown"),
            "scan_id": scan_data.get("id", scan_data.get("file_id", "")),
            "timestamp": scan_data.get("timestamp", ""),
            "scanners": {},
            "events": scan_data.get("events", []),
            "threats": [],
            "infected_count": 0,
            "total_scanners": 0
        }
        
        # Try to get scanners from different possible locations
        # If _extract_scan_data_from_response already prepared scanners, use them
        scanners = scan_data.get("scanners", {})
        
        # If scanners already prepared (from _extract_scan_data_from_response), use them
        # Otherwise, check if we have scan data with scanner results
        if not scanners and "scan" in scan_data:
            scan_obj = scan_data.get("scan", {})
            scanners = {}
            
            # Map Strelka scan results to scanner format
            scanner_mapping = {
                "clamav": "ClamAV",
                "yara": "YARA", 
                "hash": "Hash",
                "entropy": "Entropy",
                "url": "URL",
                "tlsh": "TLSH"
            }
            
            for key, scanner_name in scanner_mapping.items():
                if key in scan_obj:
                    scanner_data = scan_obj[key]
                    infected = False
                    threat = None
                    
                    # Check for infections
                    if key == "clamav":
                        infected_files = scanner_data.get("Infected files", "0")
                        if str(infected_files) != "0" and infected_files != 0:
                            infected = True
                            threat = f"ClamAV: {infected_files} infected file(s)"
                    
                    scanners[scanner_name] = {
                        "infected": infected,
                        "threat": threat,
                        "scan_result": scanner_data
                    }
        
        # If still no scanners, try alternative keys
        if not scanners and isinstance(scan_data, dict):
            if "scanner" in scan_data:
                scanners = {scan_data["scanner"]: scan_data}
            elif "results" in scan_data:
                scanners = scan_data.get("results", {})
        
        result["scanners"] = scanners
        result["total_scanners"] = len(scanners) if scanners else 0
        
        # Process scanners and extract threats
        if scanners:
            for scanner_name, scanner_result in scanners.items():
                if isinstance(scanner_result, dict):
                    if scanner_result.get("infected"):
                        result["infected_count"] += 1
                        threat = scanner_result.get("threat", "Unknown threat")
                        result["threats"].append(f"Strelka {scanner_name}: {threat}")
        
        # Extract events (YARA matches, insights, etc.)
        if "insights" in scan_data:
            result["events"].extend([{"type": "insight", "message": insight} for insight in scan_data["insights"]])
        
        # Extract YARA events if available in scan data
        if "scan" in scan_data and "yara" in scan_data["scan"]:
            yara_data = scan_data["scan"]["yara"]
            if "matches" in yara_data:
                result["events"].extend([{"rule": match.get("rule", "Unknown"), "type": "yara"} for match in yara_data["matches"]])
        
        logger.info(f"Processed result: {result['total_scanners']} scanners, {result['infected_count']} infected, {len(result['events'])} events")
        return result

    def _simulate_strelka_analysis(self, file_path: str) -> Dict[str, Any]:
        """Simulate Strelka analysis when disabled"""
        filename = os.path.basename(file_path)
        if any(keyword in filename.lower() for keyword in ["malware", "virus", "trojan"]):
            threats = ["Simulated malware detection"]
            infected_count = 2
        elif "suspicious" in filename.lower():
            threats = ["Simulated suspicious file"]
            infected_count = 1
        else:
            threats = []
            infected_count = 0
        
        return {
            "status": "simulated",
            "filename": filename,
            "scan_id": f"sim_{int(time.time())}",
            "threats": threats,
            "infected_count": infected_count,
            "total_scanners": 5,
            "scanners": {
                "ClamAV": {"infected": infected_count > 0, "threat": threats[0] if threats else None},
                "YARA": {"infected": infected_count > 0, "threat": threats[0] if threats else None}
            },
            "events": []
        }

class QilingSandbox(CuckooSandbox): # Qiling is an emulator, simulation is more appropriate
    def __init__(self, enabled: bool = False):
        super().__init__(enabled=os.getenv("QILING_ENABLED", str(enabled)).lower() == 'true')
        logger.info(f"Qiling Sandbox initialized. Enabled: {self.enabled}")

    def analyze(self, file_path: str) -> Dict[str, Any]:
        return self._simulate_analysis("Qiling Framework", file_path)
        # Real Qiling integration would involve running the emulator
        # from qiling import Qiling
        # ql = Qiling(["rootfs/x86_windows"], file_path)
        # ql.run()
        # return ql.get_results()

class FirejailSandbox(CuckooSandbox): # Firejail is a Linux sandboxing tool
    def __init__(self, enabled: bool = False):
        super().__init__(enabled=os.getenv("FIREJAIL_ENABLED", str(enabled)).lower() == 'true')
        logger.info(f"Firejail Sandbox initialized. Enabled: {self.enabled}")

    def analyze(self, file_path: str) -> Dict[str, Any]:
        return self._simulate_analysis("Firejail Sandbox", file_path)
        # Real Firejail integration would involve subprocess calls
        # import subprocess
        # try:
        #     result = subprocess.run(["firejail", "--quiet", "--net=none", file_path], capture_output=True, text=True, timeout=60)
        #     return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
        # except subprocess.TimeoutExpired:
        #     return {"status": "timeout", "error": "Firejail execution timed out"}
        # except Exception as e:
        #     return {"status": "error", "error": str(e)}

# --- Orchestrator ---

class SandboxOrchestrator:
    def __init__(self):
        # Strelka is now handled separately in main analysis flow
        self.sandboxes = [
            CuckooSandbox(),
            CAPEv2Sandbox(),
            QilingSandbox(),
            FirejailSandbox(),
        ]
        self.active_sandboxes = [s for s in self.sandboxes if s.enabled]
        logger.info(f"Sandbox Orchestrator initialized with {len(self.active_sandboxes)} active sandboxes.")

    def analyze_file(self, file_path: str) -> Dict[str, Any]:
        all_results = []
        combined_threats = []
        combined_score = 0
        active_count = 0

        for sandbox in self.active_sandboxes:
            logger.info(f"Running analysis with {sandbox.__class__.__name__} for {file_path}")
            result = sandbox.analyze(file_path)
            all_results.append({sandbox.__class__.__name__: result})
            
            if result.get("status") == "completed" or result.get("status") == "simulated":
                active_count += 1
                if result.get("threats"):
                    combined_threats.extend(result["threats"])
                if result.get("score"):
                    combined_score += result["score"]
        
        # Simple aggregation: average score, unique threats
        if active_count > 0:
            combined_score = combined_score / active_count
        
        return {
            "sandbox_results": all_results,
            "combined_threats": list(set(combined_threats)), # Unique threats
            "combined_score": combined_score,
            "active_sandboxes": active_count
        }

