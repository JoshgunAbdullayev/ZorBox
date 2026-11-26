"""
Pydantic schemas for ZORBOX analysis results.

These models enforce a strict, documented contract between the
analysis backend and every consumer (REST API, frontend, Celery
result store).  Use ``AnalysisReport.model_validate(result_dict)``
to validate & normalise any raw analysis dict before returning it.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ── Atomic building blocks ───────────────────────────────────────────────────

class FileInfo(BaseModel):
    """Basic metadata about the analysed file."""
    filename: str
    size: int = Field(ge=0)
    file_type: str
    md5: str
    sha256: str
    upload_time: str          # ISO-ish string produced by the backend


class ThreatIndicator(BaseModel):
    """A single threat / suspicious indicator discovered during analysis."""
    description: str
    severity: str = "medium"  # low | medium | high | critical
    source: str = "unknown"   # yara | pe | office | script | vt | universal | native
    category: str = "generic"


class VirusTotalResult(BaseModel):
    """VirusTotal hash-lookup result."""
    status: str = "disabled"  # disabled | found | not_found | error
    sha256: Optional[str] = None
    detected: Optional[bool] = None
    detection_ratio: Optional[str] = None
    malicious: Optional[int] = None
    suspicious: Optional[int] = None
    undetected: Optional[int] = None
    total_engines: Optional[int] = None
    community_score: Optional[int] = None
    scan_results: Optional[Dict[str, Any]] = None
    permalink: Optional[str] = None
    scan_date: Optional[int] = None
    tags: List[str] = Field(default_factory=list)
    reason: Optional[str] = None


class HeuristicScoringResult(BaseModel):
    """Output of the heuristic rule-based scoring engine."""
    heuristic_score: int = 0
    heuristic_risk_level: str = "Unknown"
    confidence: float = 0.0
    scoring_method: Optional[str] = None
    features: Optional[Dict[str, Any]] = None
    explanation: Optional[List[str]] = None
    details: Optional[Dict[str, Any]] = None


class FinalRisk(BaseModel):
    """Composite score breakdown."""
    heuristic_score: int = 0
    rule_score: int = 0
    final_score: int = 0


class DeepAIStatus(BaseModel):
    """Status of the Deep AI analysis stage."""
    status: str = "disabled"
    reason: Optional[str] = None


# ── Script analysis sub-models ───────────────────────────────────────────────

class ImportGraphEntry(BaseModel):
    """A single import discovered via AST analysis."""
    module: str
    alias: Optional[str] = None
    line: int = 0
    risk: str = "low"  # low | medium | high


class FunctionCallEntry(BaseModel):
    """A function call site discovered via AST analysis."""
    name: str
    line: int = 0
    context: str = ""
    dangerous: bool = False


class SuspiciousStringEntry(BaseModel):
    """A suspicious string literal found in the source."""
    value: str
    pattern: str = ""
    line: int = 0
    context: str = ""


class ScriptAnalysisResult(BaseModel):
    """Enriched script analysis output (regex + AST)."""
    file_statistics: Dict[str, Any] = Field(default_factory=dict)
    encoded_payloads: List[Any] = Field(default_factory=list)
    obfuscation_techniques: List[Any] = Field(default_factory=list)
    suspicious_functions: List[Any] = Field(default_factory=list)
    network_indicators: List[Any] = Field(default_factory=list)
    file_operations: List[Any] = Field(default_factory=list)
    system_interactions: List[Any] = Field(default_factory=list)
    risk_indicators: Dict[str, Any] = Field(default_factory=dict)
    code_patterns: List[Any] = Field(default_factory=list)
    import_graph: List[ImportGraphEntry] = Field(default_factory=list)
    function_calls: List[FunctionCallEntry] = Field(default_factory=list)
    suspicious_strings: List[SuspiciousStringEntry] = Field(default_factory=list)

    class Config:
        extra = "allow"


# ── Top-level report ─────────────────────────────────────────────────────────

class AnalysisReport(BaseModel):
    """
    Canonical schema for a complete analysis result.

    Every field has a sensible default so partial results (e.g. when an
    analyser is disabled) still validate.
    """
    file_info: FileInfo
    risk_level: str = "Unknown"
    final_score: int = 0
    threats: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)

    # Sub-sections (all optional — populated by whichever analysers ran)
    static_analysis: Dict[str, Any] = Field(default_factory=dict)
    analysis_details: Dict[str, Any] = Field(default_factory=dict)
    string_pattern_indicators: Dict[str, Any] = Field(default_factory=dict)
    universal_analysis: Optional[Dict[str, Any]] = None
    deep_ai_analysis: Optional[DeepAIStatus] = None
    strelka_analysis: Optional[Dict[str, Any]] = None
    cape_analysis: Optional[Dict[str, Any]] = None

    # Enrichment
    virustotal: VirusTotalResult = Field(default_factory=lambda: VirusTotalResult())

    # Scoring
    heuristic_scoring: Optional[HeuristicScoringResult] = None
    final_risk: Optional[FinalRisk] = None

    class Config:
        # Allow extra keys so new analysers dont break validation
        extra = "allow"
