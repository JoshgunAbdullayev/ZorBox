import json
import logging
import time as _time_module
from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded
from pathlib import Path
from datetime import datetime
from app.config import settings

# Initialize logging for the worker
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | CELERY:%(process)d | %(levelname)-8s | %(message)s"
)
logger = logging.getLogger(__name__)

# Celery Configuration
# Using Redis as the broker and result backend
REDIS_URL = settings.REDIS_URL

celery_app = Celery(
    "zorbox_worker",
    broker=REDIS_URL,
    backend=REDIS_URL
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=300,  # 5 minutes max per analysis
)

# Register the non-blocking CAPE polling task
try:
    from app.integrations.cape_integration import register_cape_poll_task
    cape_poll_task = register_cape_poll_task(celery_app)
except Exception as _cape_reg_err:
    cape_poll_task = None
    logger.warning("Could not register cape_poll_task: %s", _cape_reg_err)


# ── Helper: robustly mark a job as 'failed' with retries ─────────────────
def _safe_mark_failed(db_manager, file_id: str, reason: str = "", max_retries: int = 3) -> None:
    """Attempt to set analysis_status = 'failed' with exponential back-off.

    If the DB is temporarily locked (e.g. another writer holds the WAL lock)
    the first attempt may raise.  We retry up to *max_retries* times so the
    job never stays stuck at 'processing' (ghost job).
    """
    for attempt in range(1, max_retries + 1):
        try:
            db_manager.execute_write(
                "UPDATE analysis_jobs SET analysis_status = 'failed' WHERE id = ?",
                (file_id,)
            )
            return  # success
        except Exception as db_err:
            logger.warning(
                "DB update to 'failed' for %s attempt %d/%d failed: %s",
                file_id, attempt, max_retries, db_err,
            )
            if attempt < max_retries:
                _time_module.sleep(0.5 * attempt)  # 0.5 s, 1.0 s back-off
    logger.error(
        "Could not mark job %s as 'failed' after %d retries — possible ghost job!",
        file_id, max_retries,
    )


@celery_app.task(
    name="app.celery_app.analyze_file_task",
    bind=True,
    soft_time_limit=270,  # 4.5 min — gives 30 s for graceful cleanup before the 5 min hard kill
)
def analyze_file_task(self, file_path_str: str, password: str = None, file_id: str = None):
    """
    Background task to analyze a file.
    Runs the heavy AnalysisService.analyze_file() method.
    """
    import time as _time
    import traceback
    from app.services.analysis_service import get_analysis_service
    from app.core.database import db_manager
    from app.core.security import secure_memory_overwrite, secure_file_lock_again, unlock_file_permissions, secure_file_read_for_analysis

    # Prometheus metrics (imported lazily so the worker doesn't crash if
    # prometheus_client is somehow absent)
    try:
        from app.main import ANALYSIS_REQUESTS_TOTAL, ANALYSIS_DURATION_SECONDS, ANALYSIS_QUEUE_DEPTH
        _prom = True
    except Exception:
        _prom = False
    
    logger.info(f"Starting analysis task for file_id: {file_id} | Path: {file_path_str}")
    
    file_path = Path(file_path_str)
    analysis_service = get_analysis_service()  # singleton — no rebuild
    
    try:
        # Update status to 'processing' in database
        db_manager.execute_write(
            "UPDATE analysis_jobs SET analysis_status = 'processing' WHERE id = ?",
            (file_id,)
        )
        
        # Grant read access for analysis
        secure_file_read_for_analysis(file_path)

        # Prometheus: track queue depth
        if _prom:
            ANALYSIS_QUEUE_DEPTH.inc()
        _t0 = _time.perf_counter()

        # Execute analysis with progress tracking
        def update_current_step(step: str):
            logger.info(f"Task {file_id} moving to step: {step}")
            db_manager.execute_write(
                "UPDATE analysis_jobs SET current_step = ? WHERE id = ?",
                (step, file_id)
            )

        analysis_result = analysis_service.analyze_file(
            file_path_str, 
            password, 
            progress_callback=update_current_step,
            file_id=file_id or "",
        )
        
        # Determine risk level from threats count
        threats = analysis_result.get("threats", [])
        threat_count = len(threats)
        
        if threat_count == 0:
            risk_level = "Clean"
        elif threat_count <= 2:
            risk_level = "Low"
        elif threat_count <= 5:
            risk_level = "Medium"
        elif threat_count <= 10:
            risk_level = "High"
        else:
            risk_level = "Critical"
            
        file_info = analysis_result.get("file_info", {})

        # ── Persist results (DB + JSON) ──────────────────────────────
        # Wrapped in its own try/except so a DB schema mismatch or
        # write error doesn't crash the whole task silently.  If this
        # block fails the analysis JSON is still saved and the job is
        # marked 'completed_with_errors' so the frontend doesn't hang.
        try:
            # Update analysis_jobs with results
            db_manager.execute_write(
                """UPDATE analysis_jobs 
                   SET analysis_status = 'completed', 
                       risk_level = ?, 
                       final_score = ?,
                       file_type = ?
                   WHERE id = ?""",
                (
                    risk_level,
                    threat_count,
                    file_info.get("file_type", ""),
                    file_id
                )
            )
            
            # Save result JSON to results directory
            result_file = settings.RESULTS_DIR / f"{file_id}.json"
            with open(result_file, "w", encoding="utf-8") as rf:
                json.dump(analysis_result, rf, ensure_ascii=False, indent=2, default=str)
                
            # Get user_id for result attribution
            job_info = db_manager.execute_one(
                "SELECT user_id FROM analysis_jobs WHERE id = ?",
                (file_id,)
            )
            user_id = job_info["user_id"] if job_info else None

            # Save to analysis_results table
            _heuristic_scoring = analysis_result.get("heuristic_scoring") or {}
            _static = analysis_result.get("static_analysis") or {}
            _h_score = _heuristic_scoring.get("heuristic_score", 0)

            # Try with the current column name first; fall back to the
            # legacy name if the DB hasn't been migrated yet.
            try:
                db_manager.execute_write(
                    """INSERT INTO analysis_results 
                       (job_id, result_json, yara_matches, threats_count, heuristic_score, user_id)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        file_id,
                        json.dumps(analysis_result, default=str),
                        (_static.get("yara_scan") or {}).get("total_matches", 0),
                        threat_count,
                        _h_score,
                        user_id,
                    )
                )
            except Exception as insert_err:
                if "no column named heuristic_score" in str(insert_err).lower() or \
                   "no such column" in str(insert_err).lower():
                    logger.warning(
                        "DB still has legacy 'ai_score' column — falling back. "
                        "Restart the server to run the migration. Error: %s", insert_err,
                    )
                    db_manager.execute_write(
                        """INSERT INTO analysis_results 
                           (job_id, result_json, yara_matches, threats_count, ai_score, user_id)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (
                            file_id,
                            json.dumps(analysis_result, default=str),
                            (_static.get("yara_scan") or {}).get("total_matches", 0),
                            threat_count,
                            _h_score,
                            user_id,
                        )
                    )
                else:
                    raise  # re-raise if it's a different error

        except Exception as persist_err:
            # ── Graceful degradation: save what we can ───────────────
            logger.error(
                "Result persistence failed for file_id %s: %s",
                file_id, persist_err,
            )
            # Make sure the JSON is on disk even if the DB insert failed
            try:
                result_file = settings.RESULTS_DIR / f"{file_id}.json"
                analysis_result["_persist_error"] = str(persist_err)
                with open(result_file, "w", encoding="utf-8") as rf:
                    json.dump(analysis_result, rf, ensure_ascii=False, indent=2, default=str)
            except Exception:
                pass  # disk full / permissions — nothing more we can do
            # Mark the job so the frontend doesn't hang forever
            try:
                db_manager.execute_write(
                    """UPDATE analysis_jobs
                       SET analysis_status = 'completed_with_errors',
                           risk_level = ?,
                           final_score = ?
                       WHERE id = ?""",
                    (risk_level, threat_count, file_id),
                )
            except Exception:
                _safe_mark_failed(db_manager, file_id, f"Persist error: {persist_err}")

        update_current_step("progress:100")
        logger.info(f"Analysis task completed for file_id: {file_id}")

        # Prometheus: record duration & counter
        if _prom:
            ANALYSIS_DURATION_SECONDS.observe(_time.perf_counter() - _t0)
            file_type = file_info.get("file_type", "unknown")
            ANALYSIS_REQUESTS_TOTAL.labels(file_type=file_type).inc()
            ANALYSIS_QUEUE_DEPTH.dec()

        return {"status": "success", "file_id": file_id, "threat_count": threat_count}
        
    except SoftTimeLimitExceeded:
        logger.error(f"Analysis task SOFT TIME LIMIT exceeded for file_id {file_id}")
        _safe_mark_failed(db_manager, file_id, "Analysis timed out (soft limit)")
        if _prom:
            ANALYSIS_QUEUE_DEPTH.dec()
        return {"status": "error", "error": "Analysis timed out"}
    except Exception as e:
        error_msg = f"Analysis task failed for file_id {file_id}: {e}\n{traceback.format_exc()}"
        logger.error(error_msg)
        _safe_mark_failed(db_manager, file_id, str(e))
        if _prom:
            ANALYSIS_QUEUE_DEPTH.dec()
        return {"status": "error", "error": str(e)}
    finally:
        # Crucial: Always clean up the sample file after analysis
        if file_path.exists():
            try:
                # RAM storage cleanup
                secure_memory_overwrite(file_path)
                secure_file_lock_again(file_path)
                unlock_file_permissions(file_path)
                file_path.unlink()
                logger.info(f"Cleaned up sample file: {file_path}")
            except Exception as cleanup_error:
                logger.warning(f"Cleanup error in worker: {cleanup_error}")
