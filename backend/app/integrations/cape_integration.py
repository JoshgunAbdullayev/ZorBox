"""
CAPE sandbox integration utilities.

Provides a high-level client that uploads samples to CAPE, waits for the
analysis to finish and returns a normalized summary that can be rendered
alongside other analysis engines.
"""

import json
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)

COMPLETED_STATUSES = {"reported", "completed", "success", "finished", "processed"}
FAILED_STATUSES = {"failed", "error", "aborted", "stopped", "cancelled"}
INT_STATUS_MAP = {
    0: "pending",
    1: "running",
    2: "completed",
    3: "reported",
    4: "failed",
}


class CapeClient:
    """Client for interacting with a CAPE sandbox instance."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_token: Optional[str] = None,
        machine: Optional[str] = None,
        enabled: Optional[bool] = None,
        poll_interval: Optional[int] = None,
        max_wait: Optional[int] = None,
    ) -> None:
        default_base = (
            os.getenv("CAPE_API_BASE")
            or os.getenv("CAPE_BASE_URL")
            or os.getenv("CAPE_URL")
            or "http://localhost:8081"
        )
        self.base_url = (base_url or default_base).rstrip("/")
        self.api_token = api_token or os.getenv("CAPE_API_TOKEN")
        self.machine = machine or os.getenv("CAPE_MACHINE")

        env_enabled: Optional[bool] = None
        for key in ("CAPE_CLIENT_ENABLED", "CAPE_INTEGRATION_ENABLED", "CAPE_ENABLED"):
            value = os.getenv(key)
            if value is not None:
                env_enabled = value.lower() in ("1", "true", "yes", "on")
                break

        if enabled is not None:
            env_enabled = enabled

        if env_enabled is None:
            # Default to DISABLED — CAPE blocks the Celery worker for up to
            # 600 s while polling.  Operators must explicitly opt-in via
            # CAPE_ENABLED=true (or CAPE_CLIENT_ENABLED / CAPE_INTEGRATION_ENABLED).
            env_enabled = False

        self.enabled = bool(env_enabled)
        self.poll_interval = int(os.getenv("CAPE_POLL_INTERVAL", poll_interval or 10))
        self.max_wait = int(os.getenv("CAPE_MAX_WAIT", max_wait or 600))
        self.verify_tls = os.getenv("CAPE_VERIFY_TLS", "true").lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
        self.report_format = os.getenv("CAPE_REPORT_FORMAT", "json")
        self.report_retries = int(os.getenv("CAPE_REPORT_RETRIES", 3))
        self.report_retry_delay = int(os.getenv("CAPE_REPORT_RETRY_DELAY", 5))
        self.session = requests.Session()

        logger.info(
            "CAPE client initialized | Enabled: %s | Base URL: %s | Machine: %s",
            self.enabled,
            self.base_url,
            self.machine or "<auto>",
        )

    # ── Resource lifecycle ────────────────────────────────────────────

    def close(self) -> None:
        """Close the underlying requests.Session to free TCP connections."""
        try:
            self.session.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def __del__(self):
        # Best-effort cleanup if the caller forgets to close()
        self.close()

    # ------------------------------------------------------------------ #
    # Request helpers
    # ------------------------------------------------------------------ #

    def _headers(self, include_json: bool = True) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if include_json:
            headers["Content-Type"] = "application/json"
        if self.api_token:
            headers["Authorization"] = f"Token {self.api_token}"
        return headers

    def _request(self, method: str, endpoint: str, **kwargs) -> Optional[Dict[str, Any]]:
        """Wrapper around requests with unified error handling."""

        url = f"{self.base_url}{endpoint}"
        headers = kwargs.pop("headers", {})
        headers.setdefault("Accept", "application/json")
        if self.api_token:
            headers.setdefault("Authorization", f"Token {self.api_token}")
        kwargs.setdefault("timeout", 60)
        kwargs.setdefault("verify", self.verify_tls)

        try:
            response = self.session.request(method, url, headers=headers, **kwargs)
            response.raise_for_status()
            if not response.content:
                return {}

            content_type = response.headers.get("Content-Type", "")
            if "application/json" in content_type:
                return response.json()

            # CAPE sometimes sends JSON without explicit header.
            try:
                return response.json()
            except json.JSONDecodeError:
                logger.error("CAPE response is not valid JSON for %s %s", method, url)
                logger.debug("Response text: %s", response.text[:500])
                return None
        except requests.exceptions.RequestException as exc:
            logger.error("CAPE request error for %s %s: %s", method, url, exc)
            return None

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def analyze_file(self, file_path: str, description: str = "") -> Dict[str, Any]:
        """Upload a sample, wait for CAPE to finish and summarize the report."""

        if not self.enabled:
            return {
                "status": "disabled",
                "message": "CAPE integration is disabled via configuration",
                "cape_url": self.base_url,
            }

        sample_path = Path(file_path)
        if not sample_path.exists():
            return {
                "status": "error",
                "error": f"Sample not found: {file_path}",
                "cape_url": self.base_url,
            }

        submission = self._submit_sample(sample_path, description)
        if submission.get("status") != "submitted":
            return submission

        task_id = submission["task_id"]
        wait_result = self._wait_for_completion(task_id)
        if wait_result["status"] != "completed":
            wait_result["cape_url"] = self.base_url
            wait_result["task_id"] = task_id
            return wait_result

        report = self._fetch_report(task_id)
        report_available = True
        if not report:
            report_available = False
            logger.warning("CAPE report not available for task %s - using metadata fallback", task_id)
            report = {
                "info": {},
                "target": {},
                "signatures": [],
                "behavior": {},
                "network": {},
                "dropped": [],
            }

        task_view = self._request("GET", f"/apiv2/tasks/view/{task_id}/")
        task_payload = self._extract_task_info(task_view) if task_view else {}
        if isinstance(task_payload, dict):
            self._enrich_report_with_task_data(report, task_payload)
        submission_meta = self._build_submission_meta(task_view, wait_result, report.get("info"))
        summary = self._summarize_report(report, task_payload, wait_result)

        result = {
            "status": "completed",
            "task_id": task_id,
            "cape_url": self.base_url,
            "analysis_url": f"{self.base_url}/analysis/{task_id}/",
            "submission": submission_meta,
            **summary,
        }
        if not report_available:
            result.setdefault("warnings", []).append(
                "Full CAPE report not available; displaying metadata only."
            )
        return result

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _submit_sample(self, sample_path: Path, description: str) -> Dict[str, Any]:
        endpoint = "/apiv2/tasks/create/file/"
        data: Dict[str, Any] = {}
        if self.machine:
            data["machine"] = self.machine
        if description:
            data["custom"] = description[:200]

        headers = self._headers(include_json=False)
        try:
            with sample_path.open("rb") as handle:
                files = {"file": (sample_path.name, handle)}
                response = self.session.post(
                    f"{self.base_url}{endpoint}",
                    files=files,
                    data=data,
                    headers=headers,
                    timeout=120,
                    verify=self.verify_tls,
                )
            response.raise_for_status()
            payload = response.json()
            task_id = self._extract_task_id(payload)
            if not task_id:
                logger.error("CAPE submission did not return a task id: %s", payload)
                return {
                    "status": "error",
                    "error": "CAPE submission succeeded but no task id was returned",
                    "response": payload,
                }
            logger.info("CAPE submission succeeded | Task ID: %s | File: %s", task_id, sample_path.name)
            return {"status": "submitted", "task_id": task_id, "response": payload}
        except requests.exceptions.RequestException as exc:
            logger.error("CAPE submission failed: %s", exc)
            return {"status": "error", "error": str(exc)}

    def _extract_task_id(self, payload: Any) -> Optional[int]:
        if isinstance(payload, dict):
            if isinstance(payload.get("task_id"), int):
                return payload["task_id"]
            if "data" in payload:
                data_section = payload["data"]
                if isinstance(data_section, dict):
                    if isinstance(data_section.get("task_id"), int):
                        return data_section["task_id"]
                    task_ids = data_section.get("task_ids")
                    if isinstance(task_ids, list) and task_ids:
                        return task_ids[0]
            task_ids = payload.get("task_ids")
            if isinstance(task_ids, list) and task_ids:
                return task_ids[0]
        return None

    def _wait_for_completion(self, task_id: int) -> Dict[str, Any]:
        """Poll CAPE for task completion.

        When running inside a Celery task the caller should prefer the
        ``cape_poll_task`` Celery task (see module-level function) which
        uses ``self.retry()`` to free the worker between polls.  This
        synchronous fallback is kept for CLI / testing convenience.
        """
        start_time = time.time()
        last_status = None
        last_payload = None

        while time.time() - start_time < self.max_wait:
            state = self._query_task_state(task_id)
            status = state.get("status")
            payload = state.get("payload")
            source = state.get("source")
            if payload:
                last_payload = payload
            if status:
                normalized = status.lower()
                last_status = normalized
                logger.info(
                    "CAPE task %s status: %s (source=%s, elapsed=%ss)",
                    task_id,
                    status,
                    source,
                    int(time.time() - start_time),
                )
                if normalized in COMPLETED_STATUSES:
                    task_info = self._extract_task_info(payload)
                    return {"status": "completed", "task": task_info, "payload": payload}
                if normalized in FAILED_STATUSES:
                    return {
                        "status": "error",
                        "error": f"CAPE task failed with status '{status}'",
                        "task": self._extract_task_info(payload),
                    }
            else:
                logger.debug(
                    "CAPE task %s status poll returned no status (source=%s)",
                    task_id,
                    source,
                )
            time.sleep(self.poll_interval)

        logger.warning(
            "CAPE task %s timed out after %ss (last status: %s)",
            task_id,
            self.max_wait,
            last_status,
        )
        return {
            "status": "timeout",
            "error": f"CAPE analysis timed out after {self.max_wait}s",
            "last_status": last_status,
            "task": self._extract_task_info(last_payload),
        }

    def poll_once(self, task_id: int) -> Dict[str, Any]:
        """Single non-blocking status check for use in Celery retry loops.

        Returns a dict with keys:
          - ``done`` (bool): True when the task reached a terminal state.
          - ``result`` (dict): The wait-result dict (same shape as
            ``_wait_for_completion`` returns) when ``done`` is True.
        """
        state = self._query_task_state(task_id)
        status = state.get("status")
        payload = state.get("payload")
        if status:
            normalized = status.lower()
            if normalized in COMPLETED_STATUSES:
                return {
                    "done": True,
                    "result": {
                        "status": "completed",
                        "task": self._extract_task_info(payload),
                        "payload": payload,
                    },
                }
            if normalized in FAILED_STATUSES:
                return {
                    "done": True,
                    "result": {
                        "status": "error",
                        "error": f"CAPE task failed with status '{status}'",
                        "task": self._extract_task_info(payload),
                    },
                }
        return {"done": False, "result": None}

    def _query_task_state(self, task_id: int) -> Dict[str, Any]:
        """Poll CAPE for the latest task status using multiple endpoints."""
        endpoints = [
            ("status", f"/apiv2/tasks/status/{task_id}/"),
            ("view", f"/apiv2/tasks/view/{task_id}/"),
        ]

        for source, endpoint in endpoints:
            payload = self._request("GET", endpoint)
            if not payload:
                continue
            status = self._extract_status(payload)
            if status:
                return {"status": status, "payload": payload, "source": source}
            # Special case: view endpoint with completed_on timestamp
            if source == "view":
                task = self._extract_task_info(payload)
                if task and task.get("completed_on"):
                    status_value = task.get("status") or "completed"
                    return {"status": status_value, "payload": payload, "source": source}
        return {"status": None, "payload": None, "source": None}

    def _extract_status(self, payload: Any) -> Optional[str]:
        """Extract status from CAPE responses regardless of nesting/format."""
        if isinstance(payload, dict):
            for key in ("status", "state", "task_status"):
                if key in payload:
                    normalized = self._normalize_status(payload[key])
                    if normalized:
                        return normalized

            if "task" in payload and isinstance(payload["task"], dict):
                nested = self._extract_status(payload["task"])
                if nested:
                    return nested

            if "data" in payload and isinstance(payload["data"], dict):
                nested = self._extract_status(payload["data"])
                if nested:
                    return nested

            if "tasks" in payload and isinstance(payload["tasks"], list):
                for item in payload["tasks"]:
                    nested = self._extract_status(item)
                    if nested:
                        return nested

            if payload.get("reported") is True:
                return payload.get("status") or "reported"

            completed_on = payload.get("completed_on")
            if completed_on:
                return payload.get("status") or "completed"

        elif isinstance(payload, list):
            for item in payload:
                nested = self._extract_status(item)
                if nested:
                    return nested
        return None

    def _normalize_status(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            return stripped if stripped else None
        if isinstance(value, bool):
            return "reported" if value else None
        if isinstance(value, (int, float)):
            return INT_STATUS_MAP.get(int(value))
        return None

    def _extract_task_info(self, payload: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(payload, dict):
            return None
        if "task" in payload and isinstance(payload["task"], dict):
            return payload["task"]
        return payload.get("data") if isinstance(payload.get("data"), dict) else None

    def _fetch_report(self, task_id: int) -> Optional[Dict[str, Any]]:
        formats = []
        if self.report_format:
            formats.append(self.report_format)
        if "json" not in formats:
            formats.append("json")
        for extra in ("lite", "metadata"):
            if extra not in formats:
                formats.append(extra)

        last_report = None
        for attempt in range(1, self.report_retries + 1):
            for fmt in formats:
                endpoint = f"/apiv2/tasks/get/report/{task_id}/{fmt}/"
                report = self._request("GET", endpoint, headers=self._headers())
                if report:
                    last_report = report
                    if self._report_has_content(report):
                        logger.info("CAPE report fetched (format=%s, attempt=%s)", fmt, attempt)
                        return report
                else:
                    logger.debug("Empty CAPE report response for task %s (format=%s, attempt=%s)", task_id, fmt, attempt)

            if attempt < self.report_retries:
                logger.info(
                    "CAPE report not ready for task %s (attempt %s/%s). Retrying in %ss...",
                    task_id,
                    attempt,
                    self.report_retries,
                    self.report_retry_delay,
                )
                time.sleep(self.report_retry_delay)

        if last_report and self._report_has_content(last_report):
            return last_report
        logger.error("CAPE report fetch failed or empty for task %s after %s attempts", task_id, self.report_retries)
        return None

    def _report_has_content(self, report: Optional[Dict[str, Any]]) -> bool:
        if not isinstance(report, dict) or not report:
            return False
        keys_to_check = ("info", "target", "signatures", "behavior", "network", "dropped")
        return any(bool(report.get(key)) for key in keys_to_check)

    def _build_submission_meta(
        self,
        task_view: Optional[Dict[str, Any]],
        wait_result: Dict[str, Any],
        report_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        info = task_view.get("task") if isinstance(task_view, dict) else None
        submitted = info.get("added_on") if isinstance(info, dict) else None
        completed = info.get("completed_on") if isinstance(info, dict) else None
        machine = info.get("machine") if isinstance(info, dict) else None

        fallback_info = report_info or {}

        if not submitted:
            submitted = fallback_info.get("started")
        if not completed:
            completed = fallback_info.get("ended")
        if not machine and isinstance(fallback_info.get("machine"), dict):
            machine = fallback_info["machine"].get("name")

        duration_seconds = None
        if submitted and completed:
            try:
                start_ts = datetime_from_string(submitted)
                end_ts = datetime_from_string(completed)
                if start_ts and end_ts:
                    duration_seconds = max(0, (end_ts - start_ts).total_seconds())
            except Exception:
                duration_seconds = None
        if duration_seconds is None:
            duration_seconds = fallback_info.get("duration")

        return {
            "submitted_at": submitted,
            "completed_at": completed,
            "duration_seconds": duration_seconds,
            "machine": machine,
            "last_known_status": wait_result.get("status"),
        }

    def _summarize_report(
        self,
        report: Dict[str, Any],
        task_data: Optional[Dict[str, Any]] = None,
        wait_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        task_data = task_data or {}

        wait_task = None
        if isinstance(wait_result, dict) and isinstance(wait_result.get("task"), dict):
            wait_task = wait_result["task"]
        if not wait_task and isinstance(wait_result, dict):
            wait_task = wait_result.get("payload") or wait_result.get("data")

        info = report.get("info") or {}
        if not info and isinstance(task_data.get("info"), dict):
            info = task_data["info"]

        score = info.get("score")
        if score is None and isinstance(wait_task, dict):
            score = wait_task.get("score")
        severity = self._score_to_severity(score)

        signatures = self._collect_signatures(report)
        families = sorted({fam for sig in signatures for fam in sig.get("families", []) if fam})
        network_summary, network_samples = self._collect_network(report.get("network", {}))
        processes = self._collect_processes(report.get("behavior", {}))
        dropped = self._collect_dropped(report.get("dropped", []))
        behavior_summary = self._collect_behavior_summary(report)
        payloads = self._collect_payloads(report)
        execution_window = {
            "started": info.get("started") or task_data.get("started_on") or task_data.get("added_on"),
            "ended": info.get("ended") or task_data.get("completed_on") or task_data.get("ended_on"),
            "duration_seconds": info.get("duration") or task_data.get("duration"),
            "machine": None,
        }
        if isinstance(info.get("machine"), dict):
            execution_window["machine"] = info["machine"].get("name") or info["machine"].get("label")
        elif info.get("machine"):
            execution_window["machine"] = info.get("machine")
        elif isinstance(task_data.get("machine"), dict):
            execution_window["machine"] = task_data["machine"].get("name") or task_data["machine"].get("label")
        elif task_data.get("machine"):
            execution_window["machine"] = task_data.get("machine")

        if execution_window["started"] and execution_window["ended"] and not execution_window["duration_seconds"]:
            try:
                start_ts = datetime_from_string(execution_window["started"])
                end_ts = datetime_from_string(execution_window["ended"])
                if start_ts and end_ts:
                    execution_window["duration_seconds"] = max(0, (end_ts - start_ts).total_seconds())
            except Exception:
                execution_window["duration_seconds"] = None

        trimmed_report = self._build_report_excerpt(
            report,
            signatures,
            network_samples,
            processes,
            dropped,
            task_data,
        )

        if severity == "Unknown" and signatures:
            highest_sig = max([sig.get("severity") or 0 for sig in signatures], default=0)
            if highest_sig >= 4:
                severity = "Critical"
            elif highest_sig >= 3:
                severity = "High"
            elif highest_sig >= 2:
                severity = "Medium"
            elif highest_sig > 0:
                severity = "Low"

        return {
            "score": score,
            "severity": severity,
            "malware_families": families,
            "signature_hits": signatures,
            "network_summary": network_summary,
            "network_indicators": network_samples,
            "processes": processes,
            "dropped_files": dropped,
             "behavior_summary": behavior_summary,
             "payloads": payloads,
             "execution": execution_window,
            "target": self._build_target_info(report, task_data, wait_task),
            "report_excerpt": trimmed_report,
        }

    def _score_to_severity(self, score: Optional[float]) -> str:
        if score is None:
            return "Unknown"
        if score >= 8:
            return "Critical"
        if score >= 6:
            return "High"
        if score >= 4:
            return "Medium"
        if score > 0:
            return "Low"
        return "Clean"

    def _collect_signatures(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        signatures = []
        for sig in report.get("signatures", []) or []:
            if not isinstance(sig, dict):
                continue
            signatures.append(
                {
                    "name": sig.get("name"),
                    "description": sig.get("description"),
                    "severity": sig.get("severity"),
                    "categories": sig.get("categories", []),
                    "families": sig.get("families", []),
                    "marks": (sig.get("marks") or [])[:5],
                }
            )
        return signatures

    def _collect_network(self, network: Dict[str, Any]) -> (Dict[str, Any], Dict[str, Any]):
        summary = {
            "hosts": len(network.get("hosts", []) or []),
            "domains": len(network.get("domains", []) or []),
            "http_requests": len(network.get("http", []) or []),
            "dns_requests": len(network.get("dns", []) or []),
            "udp_flows": len(network.get("udp", []) or []),
            "icmp_packets": len(network.get("icmp", []) or []),
        }

        domains = [entry.get("domain") for entry in network.get("domains", []) or []]
        ips = [entry.get("ip") for entry in network.get("hosts", []) or []]
        http_samples = []
        for item in network.get("http", []) or []:
            http_samples.append(
                {
                    "method": item.get("method"),
                    "host": item.get("host"),
                    "uri": item.get("uri"),
                    "status": item.get("status"),
                }
            )
        dns_samples = []
        for item in network.get("dns", []) or []:
            dns_samples.append(
                {
                    "request": item.get("request"),
                    "answers": [ans.get("data") for ans in item.get("answers", []) if isinstance(ans, dict)],
                }
            )

        return summary, {
            "domains": [d for d in domains if d][:5],
            "ips": [ip for ip in ips if ip][:5],
            "http": http_samples[:5],
            "dns": dns_samples[:5],
        }

    def _collect_processes(self, behavior: Dict[str, Any]) -> List[Dict[str, Any]]:
        processes = []
        processtree = behavior.get("processtree") or []
        for node in processtree[:6]:
            if not isinstance(node, dict):
                continue
            processes.append(
                {
                    "name": node.get("process_name") or node.get("name"),
                    "pid": node.get("pid"),
                    "ppid": node.get("parent_id"),
                    "first_seen": node.get("time"),
                    "children": len(node.get("children", [])) if isinstance(node.get("children"), list) else 0,
                }
            )
        return processes

    def _collect_dropped(self, dropped: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        files = []
        for entry in (dropped or [])[:5]:
            if not isinstance(entry, dict):
                continue
            files.append(
                {
                    "name": entry.get("name"),
                    "size": entry.get("size"),
                    "type": entry.get("type_description") or entry.get("type"),
                    "sha256": entry.get("sha256"),
                }
            )
        return files

    def _collect_behavior_summary(self, report: Dict[str, Any]) -> Dict[str, List[str]]:
        behavior = report.get("behavior", {}) or {}
        summary = behavior.get("summary", {}) or {}

        def gather(*keys: str) -> List[str]:
            collected: List[Any] = []
            for key in keys:
                value = summary.get(key)
                if not value:
                    continue
                if isinstance(value, list):
                    collected.extend(value)
                else:
                    collected.append(value)
            return self._dedupe_list(collected)

        return {
            "accessed_files": gather(
                "files",
                "opened_files",
                "file_opened",
                "file_read",
                "file_accessed",
                "file_exists",
                "file_seen",
            ),
            "modified_files": gather(
                "file_written",
                "file_created",
                "file_deleted",
                "deleted_files",
                "written_files",
                "dropped",
                "dropped_files",
            ),
            "registry_keys": gather(
                "registry",
                "regkeys",
                "registry_keys",
                "regkey_access",
                "reg_access",
            ),
            "registry_read_keys": gather(
                "read_keys",
                "reg_read",
                "registry_read",
                "regkey_read",
                "key_read",
            ),
            "registry_written_keys": gather(
                "write_keys",
                "reg_written",
                "registry_written",
                "regkey_written",
                "key_written",
            ),
            "executed_commands": gather("executed_commands", "commands", "cmdline", "command_lines", "shell_commands"),
            "resolved_apis": gather("resolved_apis", "apis"),
            "mutexes": gather("mutexes"),
        }

    def _collect_payloads(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        payload_candidates: List[Dict[str, Any]] = []
        for key in ("payloads", "payload_files", "payload"):
            value = report.get(key)
            if isinstance(value, list):
                payload_candidates.extend([item for item in value if isinstance(item, dict)])
        cape_section = report.get("CAPE") or report.get("cape")
        if isinstance(cape_section, list):
            payload_candidates.extend([item for item in cape_section if isinstance(item, dict)])

        payloads: List[Dict[str, Any]] = []
        for entry in payload_candidates[:10]:
            payloads.append(
                {
                    "name": entry.get("name") or entry.get("cape_name") or entry.get("path"),
                    "family": entry.get("family") or entry.get("cape_type"),
                    "sha256": entry.get("sha256") or entry.get("payload_sha256"),
                    "path": entry.get("path") or entry.get("file"),
                    "description": entry.get("description"),
                }
            )
        return payloads

    def _dedupe_list(self, values: List[Any]) -> List[str]:
        seen = set()
        result: List[str] = []
        for value in values:
            if value is None:
                continue
            if isinstance(value, (dict, list)):
                try:
                    text = json.dumps(value, ensure_ascii=False, default=str)
                except Exception:
                    text = str(value)
            else:
                text = str(value)
            text = text.strip()
            if not text:
                continue
            if text in seen:
                continue
            seen.add(text)
            result.append(text)
        return result

    def _enrich_report_with_task_data(self, report: Dict[str, Any], task_data: Dict[str, Any]) -> None:
        if not isinstance(report, dict) or not isinstance(task_data, dict):
            return

        for key in ("signatures", "behavior", "network", "dropped", "dropped_files", "CAPE"):
            if not report.get(key) and task_data.get(key):
                report[key] = task_data[key]

        if not report.get("info") and isinstance(task_data.get("info"), dict):
            report["info"] = task_data["info"]

        target = report.get("target")
        if not target:
            if isinstance(task_data.get("target"), dict):
                report["target"] = task_data["target"]
            elif isinstance(task_data.get("sample"), dict):
                report["target"] = {
                    "category": task_data.get("category") or "file",
                    "file": task_data["sample"],
                }

    def _build_target_info(
        self,
        report: Dict[str, Any],
        task_data: Dict[str, Any],
        wait_task: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        candidate = report.get("target") or task_data.get("target")
        if not candidate and isinstance(wait_task, dict):
            candidate = wait_task.get("target") or wait_task.get("sample")

        if isinstance(candidate, dict):
            target = dict(candidate)
        elif isinstance(candidate, str):
            target = {
                "category": task_data.get("category")
                or (wait_task.get("category") if isinstance(wait_task, dict) else None)
                or report.get("info", {}).get("category"),
                "file": {"name": candidate},
            }
        else:
            target = {}

        file_info = target.get("file")
        if not isinstance(file_info, dict):
            file_info = {}
            target["file"] = file_info

        sample_sources: List[Dict[str, Any]] = []
        report_target = report.get("target")
        if isinstance(report_target, dict) and isinstance(report_target.get("file"), dict):
            sample_sources.append(report_target["file"])
        sample_candidate = task_data.get("sample")
        if isinstance(sample_candidate, dict):
            sample_sources.append(sample_candidate)
        task_target = task_data.get("target")
        if isinstance(task_target, dict):
            sample_sources.append(task_target)
        if isinstance(wait_task, dict):
            wt_sample = wait_task.get("sample")
            if isinstance(wt_sample, dict):
                sample_sources.append(wt_sample)
            wt_target = wait_task.get("target")
            if isinstance(wt_target, dict):
                sample_sources.append(wt_target)

        def set_default(field: str, *aliases: str):
            if file_info.get(field):
                return
            for src in sample_sources:
                for key in aliases:
                    value = src.get(key)
                    if value not in (None, "", 0):
                        file_info[field] = value
                        return

        if not file_info.get("name"):
            if isinstance(task_target, str):
                file_info["name"] = task_target
            elif isinstance(wait_task, dict) and isinstance(wait_task.get("target"), str):
                file_info["name"] = wait_task["target"]

        set_default("name", "name", "file", "target")
        set_default("path", "path", "file")
        set_default("size", "size")
        set_default("type", "type", "type_description", "category")
        set_default("md5", "md5")
        set_default("sha1", "sha1")
        set_default("sha256", "sha256")
        set_default("sha512", "sha512")

        if not target.get("category"):
            target["category"] = (
                report.get("info", {}).get("category")
                or task_data.get("category")
                or (wait_task.get("category") if isinstance(wait_task, dict) else None)
            )

        return target

    def _build_report_excerpt(
        self,
        report: Dict[str, Any],
        signatures: List[Dict[str, Any]],
        network_samples: Dict[str, Any],
        processes: List[Dict[str, Any]],
        dropped: List[Dict[str, Any]],
        task_fallback: Optional[Dict[str, Any]] = None,
    ) -> str:
        fallback_task = task_fallback or {}
        excerpt = {
            "info": report.get("info") or fallback_task.get("info") or {},
            "target": self._build_target_info(report, fallback_task, None),
            "signatures": signatures[:5],
            "network": network_samples,
            "processes": processes,
            "dropped_files": dropped,
        }
        target = excerpt.get("target")
        if isinstance(target, dict):
            file_info = target.get("file")
            if isinstance(file_info, dict):
                file_data = file_info.get("data")
                if isinstance(file_data, str) and len(file_data) > 2000:
                    file_info["data_preview"] = file_data[:2000] + "\n... (truncated)"
                    file_info.pop("data", None)
        try:
            serialized = json.dumps(excerpt, ensure_ascii=False, default=str)
            return serialized
        except Exception as exc:
            logger.debug("Failed to serialize CAPE excerpt: %s", exc)
            return "Summary unavailable"


def datetime_from_string(value: Optional[str]):
    """Parse CAPE datetime strings which are usually ISO formatted."""
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def get_cape_client() -> Optional[CapeClient]:
    """Factory that returns a configured CAPE client or None on failure."""
    try:
        client = CapeClient()
        if not client.enabled:
            logger.info("CAPE client is disabled via configuration.")
        return client
    except Exception as exc:
        logger.error("Failed to initialize CAPE client: %s", exc)
        return None


# ── Celery task for non-blocking CAPE polling ────────────────────────────
# Instead of blocking a Celery worker with time.sleep() for up to 600 s,
# this task polls once and re-schedules itself via self.retry().

def register_cape_poll_task(celery_app):
    """Register the cape_poll_task on the given Celery app.

    Called from celery_app.py after the app is created so we avoid
    circular imports.
    """

    @celery_app.task(
        name="app.integrations.cape_integration.cape_poll_task",
        bind=True,
        max_retries=60,          # 60 * 10 s = 600 s (matches max_wait)
        default_retry_delay=10,  # poll_interval
    )
    def cape_poll_task(self, cape_task_id: int, file_id: str):
        """Poll CAPE for a single task and retry until complete."""
        from app.integrations.cape_integration import get_cape_client
        from app.core.database import db_manager

        client = get_cape_client()
        if client is None or not client.enabled:
            logger.warning("CAPE poll task called but client is unavailable")
            return {"status": "error", "error": "CAPE client unavailable"}

        poll = client.poll_once(cape_task_id)

        if poll["done"]:
            wait_result = poll["result"]
            if wait_result["status"] != "completed":
                logger.warning("CAPE task %s ended with %s", cape_task_id, wait_result["status"])
                return wait_result

            # Fetch report & summarize — mirrors CapeClient.analyze_file()
            report = client._fetch_report(cape_task_id)
            if not report:
                report = {"info": {}, "target": {}, "signatures": [],
                          "behavior": {}, "network": {}, "dropped": []}

            task_view = client._request("GET", f"/apiv2/tasks/view/{cape_task_id}/")
            task_payload = client._extract_task_info(task_view) if task_view else {}
            if isinstance(task_payload, dict):
                client._enrich_report_with_task_data(report, task_payload)

            summary = client._summarize_report(report, task_payload, wait_result)
            result = {
                "status": "completed",
                "task_id": cape_task_id,
                "cape_url": client.base_url,
                "analysis_url": f"{client.base_url}/analysis/{cape_task_id}/",
                **summary,
            }

            # Persist CAPE result into the analysis job's JSON
            try:
                import json as _json
                from app.config import settings as _settings

                result_path = _settings.RESULTS_DIR / f"{file_id}.json"
                if result_path.exists():
                    with open(result_path, "r", encoding="utf-8") as fh:
                        full_result = _json.load(fh)
                    full_result["cape_analysis"] = result
                    if result.get("severity") in ("High", "Critical"):
                        full_result.setdefault("threats", []).append(
                            f"CAPE: {result['severity']} risk"
                        )
                    with open(result_path, "w", encoding="utf-8") as fh:
                        _json.dump(full_result, fh, ensure_ascii=False, indent=2, default=str)
                    logger.info("CAPE result merged into %s.json", file_id)
            except Exception as merge_err:
                logger.warning("Could not merge CAPE result: %s", merge_err)

            return result

        # Not done yet — retry after poll_interval
        logger.info(
            "CAPE task %s still running, retry %s/%s",
            cape_task_id,
            self.request.retries,
            self.max_retries,
        )
        raise self.retry(countdown=client.poll_interval)

    return cape_poll_task
