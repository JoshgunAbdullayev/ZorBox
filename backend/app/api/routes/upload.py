"""
File upload routes
"""
import hashlib
import json
import uuid
import logging
import time
from typing import Optional, Dict, Any
from datetime import datetime
from pathlib import Path
from fastapi import APIRouter, File, UploadFile, Form, HTTPException, Depends, Request

import redis

from app.dependencies import get_current_user
from app.services.file_service import FileService
from app.core.security import secure_file_write, secure_file_read_for_analysis, unlock_file_permissions
from app.celery_app import analyze_file_task
from app.core.exceptions import FileValidationError
from app.core.database import db_manager
from app.config import settings

router = APIRouter()
file_service = FileService()

logger = logging.getLogger(__name__)

# ── Rate-limiting configuration ──────────────────────────────────────────────
_RATE_LIMIT_MAX = int(__import__("os").getenv("UPLOAD_RATE_LIMIT_MAX", "10"))   # max uploads
_RATE_LIMIT_WINDOW = int(__import__("os").getenv("UPLOAD_RATE_LIMIT_WINDOW", "60"))  # per N seconds
_REDIS_URL = settings.REDIS_URL

try:
    _redis = redis.Redis.from_url(_REDIS_URL, decode_responses=True)
    _redis.ping()
    _RATE_LIMIT_AVAILABLE = True
    logger.info(f"Upload rate limiter active: {_RATE_LIMIT_MAX} uploads / {_RATE_LIMIT_WINDOW}s per user")
except Exception as _exc:
    _redis = None
    _RATE_LIMIT_AVAILABLE = False
    logger.warning(f"Redis unavailable for rate limiting ({_exc}). Rate limiting is DISABLED.")


def _check_rate_limit(user_id: str) -> None:
    """Enforce per-user upload rate limit using a Redis sliding-window counter."""
    if not _RATE_LIMIT_AVAILABLE or _redis is None:
        return  # fail-open: if Redis is down, allow the upload

    key = f"zorbox:upload_ratelimit:{user_id}"
    try:
        current = _redis.get(key)
        if current is not None and int(current) >= _RATE_LIMIT_MAX:
            ttl = _redis.ttl(key)
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Rate limit exceeded. Maximum {_RATE_LIMIT_MAX} uploads "
                    f"per {_RATE_LIMIT_WINDOW} seconds. Retry after {max(ttl, 1)}s."
                ),
            )
        pipe = _redis.pipeline()
        pipe.incr(key)
        pipe.expire(key, _RATE_LIMIT_WINDOW)  # reset window on first upload
        pipe.execute()
    except HTTPException:
        raise  # re-raise 429
    except Exception as exc:
        logger.warning(f"Rate-limit check failed ({exc}); allowing upload.")


@router.post("/upload")
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    password: Optional[str] = Form(None),
    analysis_mode: str = Form("standard"),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Upload and analyze file"""
    file_path = None

    try:
        # ── Rate limiting ────────────────────────────────────────────────
        _check_rate_limit(str(current_user["id"]))

        # Validate analysis mode
        if analysis_mode not in ["standard", "premium"]:
            analysis_mode = "standard"

        # Read file content
        content = await file.read()

        # Validate file
        file_service.validate_file(file.filename, len(content), content)

        # ── Compute SHA-256 at upload time for deduplication ─────────
        file_hash = hashlib.sha256(content).hexdigest()

        # Check for an existing *completed* analysis with the same hash
        existing = db_manager.execute_one(
            """SELECT id FROM analysis_jobs
               WHERE file_hash_sha256 = ? AND analysis_status = 'completed'
               ORDER BY created_at DESC LIMIT 1""",
            (file_hash,),
        )

        if existing:
            existing_id = existing["id"]
            # Try to load the cached result JSON
            result_path = settings.RESULTS_DIR / f"{existing_id}.json"
            if result_path.exists():
                logger.info(
                    "Dedup hit — hash %s already analysed (job %s)",
                    file_hash[:16],
                    existing_id,
                )
                return {
                    "status": "completed",
                    "file_id": existing_id,
                    "cached": True,
                    "message": "This file has already been analysed. Showing cached results.",
                }

        # ── No cache hit — proceed with normal upload & analysis ─────
        # Generate file ID and path
        file_id = file_service.generate_file_id()
        file_path = file_service.get_storage_path(file_id, file.filename)

        # Save file
        file_service.save_file(file_path, content, verbose=(analysis_mode == "premium"))

        # Prepare for analysis (get absolute path)
        analysis_path = str(file_path.absolute())

        # Save to analysis_jobs with 'pending' status (hash computed upfront)
        db_manager.execute_write(
            """INSERT INTO analysis_jobs 
               (id, filename, file_hash_sha256, file_size, file_type, 
                analysis_status, risk_level, final_score, user_id, current_step)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                file_id,
                file.filename,
                file_hash,
                len(content),
                Path(file.filename).suffix.lower(),
                "pending",
                "Processing",
                0,
                current_user["id"],
                "progress:1"
            )
        )

        # Trigger background analysis task
        # We pass the absolute path to the file in RAM (/dev/shm)
        analyze_file_task.delay(analysis_path, password, file_id)
        
        logger.info(f"Background analysis task triggered for file_id: {file_id}")

        return {
            "status": "processing",
            "file_id": file_id,
            "message": "File uploaded successfully. Analysis is running in the background."
        }

    except FileValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Upload error: {e}")
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")
    finally:
        # File cleanup is handled by the background worker in celery_app.py
        # to ensure the file exists during analysis.
        pass
