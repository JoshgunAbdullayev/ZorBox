"""
Analysis service - orchestrates file analysis
"""
import os
import logging
import tempfile
import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, Dict, Any, List
from pathlib import Path
from datetime import datetime

from app.analyzers.archive_analyzer import SimpleArchiveAnalyzer
from app.analyzers.pe_analyzer import PEAnalyzer
from app.analyzers.office_analyzer import OfficeAnalyzer
from app.analyzers.yara_scanner import YARAScanner
from app.analyzers.ai_scorer import HeuristicScorer
from app.analyzers.native_engine import StringPatternAnalyzer
from app.models.schemas import AnalysisReport

logger = logging.getLogger(__name__)

# ── Module-level ThreadPoolExecutor (reused across all analyses) ─────────
# Creating a new executor per call causes unnecessary thread creation /
# tear-down overhead ("thread churn").  A single shared pool is safe here
# because AnalysisService is itself a singleton and each task submits a
# small, bounded number of futures.
_analysis_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="analysis")

# ── Module-level singleton ───────────────────────────────────────────────────
# AnalysisService and all its sub-analyzers (YARA compiler, AI models, etc.)
# are heavy to construct.  We initialise them *once* per process and reuse
# across every Celery task / FastAPI request via get_analysis_service().

_singleton_lock = threading.Lock()
_analysis_service_instance: Optional["AnalysisService"] = None


def get_analysis_service() -> "AnalysisService":
    """Return the process-wide AnalysisService singleton (thread-safe)."""
    global _analysis_service_instance
    if _analysis_service_instance is None:
        with _singleton_lock:
            # Double-checked locking
            if _analysis_service_instance is None:
                _analysis_service_instance = AnalysisService()
                logger.info("AnalysisService singleton created")
    return _analysis_service_instance


class AnalysisService:
    """Service for orchestrating file analysis"""
    
    def __init__(self):
        self.archive_analyzer = SimpleArchiveAnalyzer()
        self.pe_analyzer = PEAnalyzer()
        self.office_analyzer = OfficeAnalyzer()
        self.yara_scanner = YARAScanner()
        self.ai_scorer = HeuristicScorer()
        self.string_pattern_analyzer = StringPatternAnalyzer()
        
        # Optional/Heavy analyzers
        self.script_analyzer = None
        self.universal_analyzer = None
        self.zorbox_ai = None
        self.deep_ai = None
        self.deep_ensemble = None
        
        # Sandbox integrations
        self.strelka_client = None
        self.litterbox_client = None
        self.cape_client = None
        
        self._initialize_optional_analyzers()
        self._initialize_sandboxes()
        self._initialize_vt()

    def _initialize_vt(self):
        """Initialize VirusTotal client"""
        self.vt_client = None
        try:
            from app.integrations.vt_client import get_vt_client
            self.vt_client = get_vt_client()
        except Exception as e:
            logger.warning(f"VirusTotal initialization failed: {e}")
    
    def _initialize_optional_analyzers(self):
        """Initialize optional/AI analyzer components"""
        # Script Analyzer
        try:
            from app.analyzers.script_analyzer import EnhancedScriptAnalyzer
            self.script_analyzer = EnhancedScriptAnalyzer()
        except ImportError:
            logger.warning("Enhanced Script Analyzer not available")
        
        # Universal Analyzer
        try:
            from app.ai.universal_analyzer import UniversalMalwareAnalyzer
            self.universal_analyzer = UniversalMalwareAnalyzer()
        except ImportError:
            logger.warning("Universal Malware Analyzer not available")
        
        # Zorbox AI
        try:
            from app.ai.zorbox_ai_model import ZorboxAIModel
            self.zorbox_ai = ZorboxAIModel()
        except ImportError:
            logger.warning("Zorbox AI Model not available")
        
        # Deep Learning AI — DISABLED: model ships without pre-trained
        # weights so predictions are random noise.  Re-enable once real
        # weights (e.g. EMBER-trained) are bundled with the application.
        # try:
        #     from app.ai.deep_ai_model import DeepMalwareDetector, DeepLearningEnsemble
        #     self.deep_ai = DeepMalwareDetector()
        #     self.deep_ensemble = DeepLearningEnsemble()
        # except ImportError:
        #     logger.warning("Deep Learning AI Models not available")
        logger.info("Deep Learning AI Models disabled (no pre-trained weights)")

    def _initialize_sandboxes(self):
        """Initialize external sandbox integrations"""
        try:
            from app.integrations.sandbox_integrations import StrelkaSandbox
            strelka_enabled = os.getenv("STRELKA_ENABLED", "false").lower() in ("1", "true", "yes")
            self.strelka_client = StrelkaSandbox(enabled=strelka_enabled)
        except Exception as e:
            logger.warning(f"Strelka initialization failed: {e}")

        try:
            from app.integrations.litterbox_integration import get_litterbox_client
            self.litterbox_client = get_litterbox_client()
        except Exception as e:
            logger.warning(f"Litterbox initialization failed: {e}")

        try:
            from app.integrations.cape_integration import get_cape_client
            self.cape_client = get_cape_client()
        except Exception as e:
            logger.warning(f"CAPE initialization failed: {e}")

    def analyze_file(self, file_path: str, password: str = None, progress_callback: Optional[callable] = None, file_id: str = "") -> Dict[str, Any]:
        """
        Main entry point for file analysis.
        Orchestrates all analyzers.
        """
        def update_progress(step: str):
            if progress_callback:
                progress_callback(step)

        update_progress("progress:2")
        file_info = self._get_file_info(file_path)
        update_progress("progress:8")

        # ── VirusTotal hash lookup (pre-analysis enrichment) ─────────
        vt_result = {"status": "disabled"}
        if self.vt_client and self.vt_client.enabled:
            try:
                vt_result = self.vt_client.lookup_hash(file_info["sha256"])
                logger.info("VT lookup for %s: %s", file_info["sha256"], vt_result.get("status"))
            except Exception as exc:
                logger.warning("VT lookup failed: %s", exc)
                vt_result = {"status": "error", "reason": str(exc)}
        update_progress("progress:10")

        analysis_result = {
            "file_info": file_info,
            "risk_level": "Unknown",
            "threats": [],
            "analysis_details": {},
            "string_pattern_indicators": {},
            "warnings": [],
            "static_analysis": {},
            "virustotal": vt_result,
            "file_id": file_id,
        }
        
        task_desc = f"File analysis: {file_info.get('filename')} (SHA256: {file_info.get('sha256')})"
        
        try:
            path_obj = Path(file_path)
            file_extension = path_obj.suffix.lower()
            
            # 1. Static Analysis based on file type
            update_progress("code_analysis")
            update_progress("progress:12")
            update_progress("progress:16")
            if file_extension == '.zip':
                archive_result = self.archive_analyzer.analyze_zip(file_path, password)
                analysis_result.update(archive_result)
            
            elif file_extension == '.rar':
                archive_result = self.archive_analyzer.analyze_rar(file_path, password)
                analysis_result.update(archive_result)
                # Recursive analysis for RAR content
                if archive_result.get("extracted_files"):
                    for extracted in archive_result["extracted_files"]:
                        if extracted["filename"].lower().endswith(('.exe', '.dll')):
                            with tempfile.NamedTemporaryFile(delete=False, suffix=Path(extracted["filename"]).suffix) as tmp:
                                tmp.write(extracted["content"])
                                tmp_name = tmp.name
                            try:
                                pe_res = self.pe_analyzer.analyze(tmp_name)
                                analysis_result["threats"].extend([f"RAR/{extracted['filename']}: {t}" for t in pe_res["threats"]])
                            finally:
                                os.unlink(tmp_name)
            
            elif file_extension in ('.exe', '.dll'):
                pe_res = self.pe_analyzer.analyze(file_path)
                analysis_result["threats"].extend(pe_res["threats"])
                analysis_result["static_analysis"]["pe_analysis"] = pe_res
            
            elif file_extension in ('.docx', '.doc', '.xls', '.xlsx', '.ppt', '.pptx'):
                office_res = self.office_analyzer.analyze(file_path)
                analysis_result["threats"].extend(office_res["threats"])
                analysis_result["static_analysis"]["office_analysis"] = office_res
            
            elif file_extension in ('.ps1', '.js', '.vbs', '.bat', '.cmd', '.py'):
                if self.script_analyzer:
                    script_res = self.script_analyzer.analyze(file_path, file_extension)
                    analysis_result["threats"].extend(script_res["threats"])
                    analysis_result["static_analysis"]["script_analysis"] = script_res.get("script_analysis", {})
            
            elif file_extension == '.pdf':
                analysis_result.update(self._analyze_pdf(file_path))
                update_progress("progress:25")

            update_progress("progress:30")

            # ── Parallel analysis stages ─────────────────────────────
            # YARA, Universal Analyzer, and String Pattern Analysis are
            # independent of each other and of the type-specific static
            # analysis above.  We run them concurrently to cut latency.

            futures: Dict[str, Any] = {}
            # Reuse the module-level thread pool instead of creating one per call
            pool = _analysis_pool

            # 2a. YARA scanning
            def _run_yara():
                return self.yara_scanner.scan(file_path)
            futures["yara"] = pool.submit(_run_yara)

            # 2b. Universal Analyzer
            if self.universal_analyzer:
                def _run_universal():
                    return self.universal_analyzer.analyze_file(file_path)
                futures["universal"] = pool.submit(_run_universal)

            # 2c. String Pattern Analysis
            if file_extension in ('.exe', '.dll', '.ps1', '.py', '.js', '.vbs', '.bat', '.cmd'):
                def _run_string_pattern():
                    return self.string_pattern_analyzer.analyze(file_path)
                futures["string_pattern"] = pool.submit(_run_string_pattern)

            # Collect results as they finish
            for name, future in futures.items():
                try:
                    res = future.result(timeout=120)

                    if name == "yara":
                        if res.get("total_matches", 0) > 0:
                            analysis_result["static_analysis"]["yara_scan"] = res
                            for rule in res.get("matched_rules", []):
                                analysis_result["threats"].append(f"YARA match: {rule}")

                    elif name == "universal":
                        analysis_result["universal_analysis"] = res
                        analysis_result["threats"].extend(
                            [f"Universal: {t}" for t in res.get("threats_detected", [])]
                        )

                    elif name == "string_pattern":
                        analysis_result["string_pattern_indicators"] = res.get("native_analysis", {})

                except Exception as exc:
                    logger.warning("Parallel stage '%s' failed: %s", name, exc)
                    if name == "string_pattern":
                        analysis_result["string_pattern_indicators"] = {
                            "error": "String pattern analysis failed",
                            "details": str(exc),
                        }

            update_progress("progress:62")

            # 4. Neural Network / AI analysis — DISABLED (no pre-trained weights)
            # Results from an untrained model are random noise and would
            # mislead consumers of the report.  The stage is skipped until
            # real weights are available.
            if self.deep_ai:
                logger.info("Skipping Deep AI prediction (disabled — no weights)")
            analysis_result["deep_ai_analysis"] = {
                "status": "disabled",
                "reason": "Model has no pre-trained weights. Predictions would be random."
            }
            
            update_progress("progress:62")

            # 6. External Sandboxes (Async-compatible checks)
            if self.strelka_client:
                try:
                    strelka_res = self.strelka_client.analyze(file_path, description=task_desc)
                    analysis_result["strelka_analysis"] = strelka_res
                    analysis_result["threats"].extend(strelka_res.get("threats", []))
                except Exception as e:
                    logger.warning(f"Strelka failed: {e}")
            
            update_progress("progress:78")

            if self.cape_client:
                try:
                    if not self.cape_client.enabled:
                        analysis_result["cape_analysis"] = {
                            "status": "disabled",
                            "message": "CAPE integration is disabled via configuration",
                        }
                    else:
                        # Submit sample to CAPE (non-blocking)
                        from app.integrations.cape_integration import CapeClient
                        sample_path = Path(file_path)
                        submission = self.cape_client._submit_sample(sample_path, task_desc)
                        if submission.get("status") == "submitted":
                            cape_task_id = submission["task_id"]
                            # Fire async Celery task for polling instead of
                            # blocking the worker for up to 600 s.
                            try:
                                from app.celery_app import cape_poll_task as _cpt
                                if _cpt is not None:
                                    file_id = analysis_result.get("file_id", "")
                                    _cpt.delay(cape_task_id, file_id)
                                    analysis_result["cape_analysis"] = {
                                        "status": "polling",
                                        "task_id": cape_task_id,
                                        "message": "CAPE analysis submitted; results will be merged asynchronously.",
                                    }
                                    logger.info("CAPE poll task dispatched for task %s", cape_task_id)
                                else:
                                    # Fallback: synchronous wait (legacy)
                                    cape_res = self.cape_client.analyze_file(file_path, description=task_desc)
                                    analysis_result["cape_analysis"] = cape_res
                                    if cape_res.get("severity") in ("High", "Critical"):
                                        analysis_result["threats"].append(f"CAPE: {cape_res.get('severity')} risk")
                            except ImportError:
                                cape_res = self.cape_client.analyze_file(file_path, description=task_desc)
                                analysis_result["cape_analysis"] = cape_res
                                if cape_res.get("severity") in ("High", "Critical"):
                                    analysis_result["threats"].append(f"CAPE: {cape_res.get('severity')} risk")
                        else:
                            analysis_result["cape_analysis"] = submission
                except Exception as e:
                    logger.warning(f"CAPE failed: {e}")
            
            update_progress("progress:90")

            # ── VirusTotal threat enrichment ─────────────────────────
            if vt_result.get("status") == "found" and vt_result.get("malicious", 0) > 0:
                analysis_result["threats"].append(
                    f"VirusTotal: {vt_result['detection_ratio']} engines flagged this file"
                )

            # 7. Final Scoring
            update_progress("risk_assessment")
            update_progress("progress:95")
            try:
                score_res = self.ai_scorer.calculate_score(analysis_result)
                analysis_result["heuristic_scoring"] = score_res
                analysis_result["risk_level"] = score_res.get("heuristic_risk_level", "Unknown")
                analysis_result["final_score"] = score_res.get("heuristic_score", 0)
            except Exception as score_exc:
                logger.error("Heuristic scoring failed: %s", score_exc)
                analysis_result["heuristic_scoring"] = {
                    "heuristic_score": 0,
                    "heuristic_risk_level": "Unknown",
                    "confidence": 0.0,
                    "scoring_method": "fallback",
                    "explanation": [f"Scoring error: {score_exc}"],
                }
                analysis_result["risk_level"] = "Unknown"
                analysis_result["final_score"] = 0

        except Exception as e:
            logger.error(f"Analysis orchestration error: {e}")
            analysis_result["warnings"].append(f"Orchestration error: {str(e)}")

        # ── Ensure heuristic_scoring is always a dict (never None) ────────
        if not isinstance(analysis_result.get("heuristic_scoring"), dict):
            analysis_result["heuristic_scoring"] = {
                "heuristic_score": 0,
                "heuristic_risk_level": analysis_result.get("risk_level", "Unknown"),
                "confidence": 0.0,
                "scoring_method": "fallback",
                "explanation": ["Scoring was not performed or returned incomplete data."],
            }

        # ── Validate result against Pydantic schema ──────────────────
        try:
            report = AnalysisReport.model_validate(analysis_result)
            analysis_result = report.model_dump(mode="json")
        except Exception as exc:
            logger.warning("Schema validation skipped: %s", exc)

        # Post-validation guard: Pydantic may set heuristic_scoring back to None
        if not isinstance(analysis_result.get("heuristic_scoring"), dict):
            analysis_result["heuristic_scoring"] = {
                "heuristic_score": 0,
                "heuristic_risk_level": "Unknown",
                "confidence": 0.0,
                "scoring_method": "fallback",
                "explanation": [],
            }

        return analysis_result
    
    def _analyze_pdf(self, file_path: str) -> Dict[str, Any]:
        """PDF specific heuristics"""
        result = {"threats": [], "analysis_details": {}}
        try:
            with open(file_path, 'rb') as f:
                content = f.read(16384) # Check larger chunk for PDF
            for flag, desc in [(b'/JavaScript', "Contains JavaScript"), 
                               (b'/Launch', "Contains launch action"),
                               (b'/EmbeddedFile', "Contains embedded file")]:
                if flag in content:
                    result["threats"].append(f"PDF indicator: {desc}")
        except Exception as e:
            result["analysis_details"]["pdf_error"] = str(e)
        return result

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """Get basic file information"""
        stat_info = os.stat(file_path)
        return {
            "filename": os.path.basename(file_path),
            "size": stat_info.st_size,
            "file_type": Path(file_path).suffix.lower(),
            "md5": self._calculate_hash(file_path, 'md5'),
            "sha256": self._calculate_hash(file_path, 'sha256'),
            "upload_time": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def _calculate_hash(self, file_path: str, algorithm: str) -> str:
        """Calculate file hash"""
        hash_func = getattr(hashlib, algorithm)()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_func.update(chunk)
        return hash_func.hexdigest()

