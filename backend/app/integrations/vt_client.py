"""
VirusTotal integration for ZORBOX.

Performs hash-based lookups against the VirusTotal v3 API so we can
enrich analysis reports with community AV detection data without
uploading the sample itself.

Usage:
    from app.integrations.vt_client import get_vt_client
    client = get_vt_client()
    result = client.lookup_hash("sha256_hash_here")
"""
import logging
import time
from typing import Optional, Dict, Any

import requests

from app.config import settings

logger = logging.getLogger(__name__)

# VT v3 base URL
_VT_API_BASE = "https://www.virustotal.com/api/v3"


class VTClient:
    """Lightweight VirusTotal v3 API client (hash lookup only)."""

    def __init__(self, api_key: str = "", enabled: bool = False):
        self.api_key = api_key
        self.enabled = enabled and bool(api_key)
        self._headers = {"x-apikey": self.api_key} if self.api_key else {}
        if self.enabled:
            logger.info("VirusTotal client initialised (API key present)")
        else:
            logger.info("VirusTotal client disabled (no API key or not enabled)")

    # ── Public API ────────────────────────────────────────────────────────

    def lookup_hash(self, sha256: str) -> Dict[str, Any]:
        """
        Query VT for an existing report by SHA-256 hash.

        Returns a dict with:
            detected       – bool, True if ≥ 1 AV flagged the file
            detection_ratio – "12/72" style string
            malicious      – int, number of AVs that flagged the file
            undetected     – int
            total_engines  – int
            community_score – int (positive = community says malicious)
            scan_results   – dict[engine_name → {"detected": bool, "result": str|None}]
            permalink      – URL to the VT report
            status         – "found" | "not_found" | "error" | "disabled"
        """
        if not self.enabled:
            return {"status": "disabled", "reason": "VirusTotal integration is not enabled"}

        sha256 = sha256.strip().lower()
        url = f"{_VT_API_BASE}/files/{sha256}"

        try:
            resp = requests.get(url, headers=self._headers, timeout=30)

            if resp.status_code == 404:
                return {"status": "not_found", "sha256": sha256}

            if resp.status_code == 429:
                logger.warning("VirusTotal rate-limit hit — skipping lookup")
                return {"status": "error", "reason": "rate_limit"}

            resp.raise_for_status()
            data = resp.json().get("data", {})
            attrs = data.get("attributes", {})

            stats = attrs.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            undetected = stats.get("undetected", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values()) if stats else 0

            # Compact per-engine results (top-level only)
            raw_results = attrs.get("last_analysis_results", {})
            scan_results: Dict[str, Dict[str, Any]] = {}
            for engine, info in raw_results.items():
                scan_results[engine] = {
                    "detected": info.get("category") in ("malicious", "suspicious"),
                    "result": info.get("result"),
                }

            community = attrs.get("total_votes", {})
            community_score = community.get("malicious", 0) - community.get("harmless", 0)

            return {
                "status": "found",
                "sha256": sha256,
                "detected": malicious > 0,
                "detection_ratio": f"{malicious}/{total}",
                "malicious": malicious,
                "suspicious": suspicious,
                "undetected": undetected,
                "total_engines": total,
                "community_score": community_score,
                "scan_results": scan_results,
                "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
                "scan_date": attrs.get("last_analysis_date"),
                "tags": attrs.get("tags", []),
            }

        except requests.RequestException as exc:
            logger.error("VirusTotal lookup failed for %s: %s", sha256, exc)
            return {"status": "error", "reason": str(exc)}


# ── Module-level singleton ───────────────────────────────────────────────────

_vt_instance: Optional[VTClient] = None


def get_vt_client() -> VTClient:
    """Return the process-wide VTClient singleton."""
    global _vt_instance
    if _vt_instance is None:
        _vt_instance = VTClient(
            api_key=settings.VIRUSTOTAL_API_KEY,
            enabled=settings.VIRUSTOTAL_ENABLED,
        )
    return _vt_instance
