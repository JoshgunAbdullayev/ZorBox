"""
Deterministic rule-based heuristic risk scoring engine.

Replaces the previous LogisticRegression model that was trained on only 9
hardcoded synthetic samples.  This engine uses calibrated, weighted rules
derived from the concrete analysis artifacts produced earlier in the
pipeline (YARA hits, threat list, entropy, encoded payloads, obfuscation,
network indicators, sandbox results, etc.).

No ML dependencies are required.
"""

import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)


# ── Weight / threshold constants ─────────────────────────────────────────────
# Each constant was chosen so that a single strong signal (e.g. a critical
# YARA hit) can push the score into "High", while a clean file stays at 0.

_W_YARA = 8              # points per YARA rule match
_W_THREAT = 4             # points per threat entry
_W_ENTROPY = 15           # bonus when max section entropy > 7.5
_W_ENCODED = 6            # points per encoded payload
_W_OBFUSCATION = 7        # points per obfuscation technique
_W_NETWORK = 3            # points per network indicator
_W_CAPE_CRITICAL = 30     # CAPE severity "Critical"
_W_CAPE_HIGH = 20         # CAPE severity "High"
_W_CAPE_MEDIUM = 10       # CAPE severity "Medium"
_W_SANDBOX_SUSPICIOUS = 5 # per suspicious item from string-pattern analysis
_W_SUS_FUNC = 5           # points per suspicious function (CRITICAL/HIGH)
_W_CODE_PATTERN = 4       # points per dangerous code pattern
_W_SCRIPT_RISK = 0.5      # multiplier for script risk_indicators.total_risk_score
_W_DANGEROUS_CALL = 3     # points per dangerous AST function call
_W_HIGH_RISK_IMPORT = 4   # points per high-risk import
_W_SUS_STRING = 2         # points per suspicious string match

# Risk-level thresholds (score is capped at 100)
_THRESH_CRITICAL = 70
_THRESH_HIGH = 40
_THRESH_MEDIUM = 15
# Everything below MEDIUM → Low; score 0 → Clean


class HeuristicScorer:
    """
    Deterministic, rule-based heuristic risk scoring engine.

    Produces a score in [0, 100] and maps it to one of five risk levels:
    Clean, Low, Medium, High, Critical.
    """

    def __init__(self):
        # No model to initialise — intentionally lightweight
        pass

    # ── public API (same signature as before) ────────────────────────────────

    def calculate_score(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate a deterministic risk score from the analysis result dict.

        Returns a dict with heuristic scoring results.
        """
        features = self._extract_features(analysis_result)
        score = self._score_from_features(features, analysis_result)
        risk_level = self._risk_level(score)
        explanation = self._build_explanation(features, score, risk_level)

        return {
            "heuristic_score": score,
            "heuristic_risk_level": risk_level,
            "confidence": 1.0,           # deterministic → always full confidence
            "scoring_method": "rule-based-v1",
            "features": features,
            "explanation": explanation,
        }

    # ── feature extraction ───────────────────────────────────────────────────

    @staticmethod
    def _extract_features(ar: Dict[str, Any]) -> Dict[str, Any]:
        """Pull numeric features from the aggregated analysis result."""
        static = ar.get("static_analysis") or {}

        # YARA
        yara = static.get("yara_scan") or {}
        yara_matches = float(yara.get("total_matches", 0) or 0)

        # Threats
        threats_count = float(len(ar.get("threats") or []))

        # PE entropy
        entropy_score = 0.0
        pe = static.get("pe_analysis") or {}
        sections = (pe.get("pe_info") or {}).get("sections") or []
        if sections:
            entropies = [s.get("entropy", 0.0) for s in sections]
            entropy_score = max(entropies) if entropies else 0.0

        # Script-level features
        script = static.get("script_analysis") or {}
        encoded_payloads = float(len(script.get("encoded_payloads") or []))
        obfuscation_count = float(len(script.get("obfuscation_techniques") or []))
        network_indicators = float(len(script.get("network_indicators") or []))

        # Suspicious functions from script analysis
        sus_funcs = script.get("suspicious_functions") or []
        sus_func_count = float(sum(
            1 for f in sus_funcs
            if isinstance(f, dict) and f.get("risk_level", "") in ("CRITICAL", "HIGH")
        ))

        # Code patterns (eval/exec/Function) from script analysis
        code_patterns = float(len(script.get("code_patterns") or []))

        # Script risk score from risk_indicators
        risk_ind = script.get("risk_indicators") or {}
        script_risk_score = float(risk_ind.get("total_risk_score", 0) or 0)

        # AST-based features (Python files)
        import_graph = script.get("import_graph") or []
        high_risk_imports = float(sum(
            1 for i in import_graph
            if isinstance(i, dict) and i.get("risk") == "high"
        ))
        func_calls = script.get("function_calls") or []
        dangerous_calls = float(sum(
            1 for c in func_calls
            if isinstance(c, dict) and c.get("dangerous")
        ))
        sus_strings = float(len(script.get("suspicious_strings") or []))

        # String-pattern analysis summary
        sandbox_suspicious = 0.0
        sb = ar.get("string_pattern_indicators", {})
        if isinstance(sb, dict):
            summary = sb.get("summary") or {}
            sandbox_suspicious = float(summary.get("suspicious_count", 0) or 0)

        # CAPE severity (string)
        cape = ar.get("cape_analysis") or {}
        cape_severity = (cape.get("severity") or "").lower() if isinstance(cape, dict) else ""

        return {
            "yara_matches": yara_matches,
            "threats_count": threats_count,
            "max_section_entropy": entropy_score,
            "encoded_payloads": encoded_payloads,
            "obfuscation_count": obfuscation_count,
            "network_indicators": network_indicators,
            "sus_func_count": sus_func_count,
            "code_patterns": code_patterns,
            "script_risk_score": script_risk_score,
            "high_risk_imports": high_risk_imports,
            "dangerous_calls": dangerous_calls,
            "sus_strings": sus_strings,
            "sandbox_suspicious": sandbox_suspicious,
            "cape_severity": cape_severity,
        }

    # ── scoring logic ────────────────────────────────────────────────────────

    @staticmethod
    def _score_from_features(f: Dict[str, Any], ar: Dict[str, Any]) -> int:
        raw = 0.0

        raw += f["yara_matches"] * _W_YARA
        raw += f["threats_count"] * _W_THREAT
        raw += f["encoded_payloads"] * _W_ENCODED
        raw += f["obfuscation_count"] * _W_OBFUSCATION
        raw += f["network_indicators"] * _W_NETWORK
        raw += f["sandbox_suspicious"] * _W_SANDBOX_SUSPICIOUS
        raw += f["sus_func_count"] * _W_SUS_FUNC
        raw += f["code_patterns"] * _W_CODE_PATTERN
        raw += f["script_risk_score"] * _W_SCRIPT_RISK
        raw += f["high_risk_imports"] * _W_HIGH_RISK_IMPORT
        raw += f["dangerous_calls"] * _W_DANGEROUS_CALL
        raw += f["sus_strings"] * _W_SUS_STRING

        # Entropy bonus
        if f["max_section_entropy"] > 7.5:
            raw += _W_ENTROPY
        elif f["max_section_entropy"] > 7.0:
            raw += _W_ENTROPY * 0.5

        # CAPE severity bonus
        cape_sev = f.get("cape_severity", "")
        if cape_sev == "critical":
            raw += _W_CAPE_CRITICAL
        elif cape_sev == "high":
            raw += _W_CAPE_HIGH
        elif cape_sev == "medium":
            raw += _W_CAPE_MEDIUM

        return min(int(raw), 100)

    @staticmethod
    def _risk_level(score: int) -> str:
        if score == 0:
            return "Clean"
        if score >= _THRESH_CRITICAL:
            return "Critical"
        if score >= _THRESH_HIGH:
            return "High"
        if score >= _THRESH_MEDIUM:
            return "Medium"
        return "Low"

    # ── human-readable explanation ───────────────────────────────────────────

    @staticmethod
    def _build_explanation(features: Dict[str, Any], score: int, level: str) -> List[str]:
        lines: List[str] = []

        ym = features["yara_matches"]
        if ym:
            lines.append(f"YARA matched {int(ym)} rule(s) (+{int(ym * _W_YARA)} pts)")

        tc = features["threats_count"]
        if tc:
            lines.append(f"{int(tc)} threat(s) flagged by analyzers (+{int(tc * _W_THREAT)} pts)")

        ent = features["max_section_entropy"]
        if ent > 7.0:
            lines.append(f"High section entropy ({ent:.2f}) suggests packing/encryption")

        ep = features["encoded_payloads"]
        if ep:
            lines.append(f"{int(ep)} encoded payload(s) detected (+{int(ep * _W_ENCODED)} pts)")

        ob = features["obfuscation_count"]
        if ob:
            lines.append(f"{int(ob)} obfuscation technique(s) (+{int(ob * _W_OBFUSCATION)} pts)")

        ni = features["network_indicators"]
        if ni:
            lines.append(f"{int(ni)} network indicator(s) (+{int(ni * _W_NETWORK)} pts)")

        ss = features["sandbox_suspicious"]
        if ss:
            lines.append(f"{int(ss)} suspicious string-pattern findings (+{int(ss * _W_SANDBOX_SUSPICIOUS)} pts)")

        sf = features.get("sus_func_count", 0)
        if sf:
            lines.append(f"{int(sf)} dangerous function(s) in script (+{int(sf * _W_SUS_FUNC)} pts)")

        cp = features.get("code_patterns", 0)
        if cp:
            lines.append(f"{int(cp)} suspicious code pattern(s) (+{int(cp * _W_CODE_PATTERN)} pts)")

        srs = features.get("script_risk_score", 0)
        if srs:
            lines.append(f"Script risk score: {srs:.0f} (+{int(srs * _W_SCRIPT_RISK)} pts)")

        hri = features.get("high_risk_imports", 0)
        if hri:
            lines.append(f"{int(hri)} high-risk import(s) (+{int(hri * _W_HIGH_RISK_IMPORT)} pts)")

        dc = features.get("dangerous_calls", 0)
        if dc:
            lines.append(f"{int(dc)} dangerous function call(s) via AST (+{int(dc * _W_DANGEROUS_CALL)} pts)")

        sst = features.get("sus_strings", 0)
        if sst:
            lines.append(f"{int(sst)} suspicious string(s) (+{int(sst * _W_SUS_STRING)} pts)")

        cape = features.get("cape_severity", "")
        if cape:
            lines.append(f"CAPE sandbox severity: {cape}")

        if not lines:
            lines.append("No significant risk indicators detected.")

        lines.append(f"Final score: {score}/100 → {level}")
        return lines


# Backward-compatible alias — existing imports still work
AIScoringEngine = HeuristicScorer
