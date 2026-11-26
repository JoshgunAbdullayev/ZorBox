"""
Analysis routes - get results, history, AI analysis
"""
import json
import asyncio
import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Form, Depends, Query
from pathlib import Path

from app.dependencies import get_current_user
from app.core.database import db_manager
from app.config import settings
from app.core.exceptions import AnalysisError

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/results/{file_id}")
async def get_results(
    file_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get analysis results"""
    result_file = settings.RESULTS_DIR / f"{file_id}.json"
    if not result_file.exists():
        # Try to find in database
        row = db_manager.execute_one(
            "SELECT id FROM analysis_jobs WHERE id = ? OR file_hash_sha256 = ?",
            (file_id, file_id)
        )
        if row:
            actual_file_id = row["id"]
            result_file = settings.RESULTS_DIR / f"{actual_file_id}.json"
            if not result_file.exists():
                raise HTTPException(404, "Analysis results not found")
        else:
            raise HTTPException(404, "Analysis results not found")
    
    try:
        with open(result_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Error reading results: {e}")
        raise HTTPException(500, f"Failed to read analysis results: {str(e)}")


@router.post("/analyze/ai")
async def analyze_with_ai(
    file_id: str = Form(...),
    question: Optional[str] = Form(None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Analyze file with AI using LLaMA"""
    try:
        logger.info(f"AI analysis requested for file_id: {file_id}, question: {question}")
        result_file = settings.RESULTS_DIR / f"{file_id}.json"
        
        if not result_file.exists():
            row = db_manager.execute_one(
                "SELECT id FROM analysis_jobs WHERE id = ? OR file_hash_sha256 = ?",
                (file_id, file_id)
            )
            if row:
                actual_file_id = row["id"]
                result_file = settings.RESULTS_DIR / f"{actual_file_id}.json"
                if not result_file.exists():
                    raise HTTPException(404, f"Analysis results not found for file_id: {file_id}")
            else:
                raise HTTPException(404, f"Analysis results not found for file_id: {file_id}")
        
        with open(result_file, 'r', encoding='utf-8') as f:
            analysis_data = json.load(f)
        
        try:
            from app.ai.local_llama import ask_llama
            
            # Format analysis data for prompt
            report_text = json.dumps(analysis_data, indent=2, ensure_ascii=False)[:5000]
            
            system_prompt = """You are ZORBOX AI, an expert malware analyst assistant. 

CRITICALLY IMPORTANT:
- You ALWAYS identify yourself as ZORBOX AI if asked about your identity.
- NEVER mention Meta LLaMA, LLaMA, or any other model name.
- If asked "who are you" or "what are you", answer: "I am ZORBOX AI, a cybersecurity expert."

Analyze the provided malware analysis report and provide:
1. Overall threat assessment
2. Key findings and indicators
3. Behavioral analysis
4. Security recommendations
5. Risk level explanation

IMPORTANT: Your response must be maximum 50 sentences long. Be concise, technical, and actionable. Focus on IOCs, TTPs, and actionable intelligence."""
            
            if question:
                prompt = f"{system_prompt}\n\nUser Question: {question}\n\nAnalysis Report:\n{report_text}\n\nProvide your analysis in maximum 50 sentences."
            else:
                prompt = f"{system_prompt}\n\nAnalysis Report:\n{report_text}\n\nPlease provide a comprehensive analysis of this malware sample in maximum 50 sentences."
            
            logger.info("Calling LLaMA for analysis...")
            ai_analysis = await asyncio.to_thread(ask_llama, prompt, max_tokens=800)
            logger.info(f"AI analysis completed, length: {len(ai_analysis) if ai_analysis else 0} characters")
            
            return {
                "status": "completed",
                "file_id": file_id,
                "ai_analysis": ai_analysis,
                "question": question
            }
        except ImportError as import_error:
            logger.error(f"LLaMA import error: {import_error}")
            raise HTTPException(500, f"LLaMA integration not available. Error: {str(import_error)}")
        except Exception as llama_error:
            logger.error(f"LLaMA analysis error: {llama_error}")
            raise HTTPException(500, f"LLaMA AI analysis failed: {str(llama_error)}")
    
    except HTTPException:
        raise
    except FileNotFoundError as e:
        logger.error(f"File not found: {e}")
        raise HTTPException(404, f"Analysis results file not found: {str(e)}")
    except json.JSONDecodeError as e:
        logger.error(f"JSON decode error: {e}")
        raise HTTPException(500, f"Failed to parse analysis results: {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error in AI analysis: {e}")
        raise HTTPException(500, f"AI analysis failed: {str(e)}")


@router.get("/history")
async def get_analysis_history(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    risk_level: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get analysis history"""
    try:
        query = """
            SELECT
                j.id,
                j.filename,
                j.file_hash_sha256,
                j.file_size,
                j.file_type,
                j.upload_time,
                j.risk_level,
                j.final_score,
                j.created_at,
                r.threats_count
            FROM analysis_jobs j
            LEFT JOIN analysis_results r ON j.id = r.job_id
            WHERE j.user_id = ?
        """
        params = [current_user["id"]]
        
        if risk_level:
            query += " AND j.risk_level = ?"
            params.append(risk_level)
        
        query += " ORDER BY j.created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        
        rows = db_manager.execute(query, tuple(params))
        history = []
        for row in rows:
            history.append({
                "id": row["id"],
                "filename": row["filename"],
                "file_hash_sha256": row["file_hash_sha256"],
                "file_size": row["file_size"],
                "file_type": row["file_type"],
                "upload_time": row["upload_time"],
                "risk_level": row["risk_level"],
                "final_score": row["final_score"],
                "created_at": row["created_at"],
                "threats_count": row["threats_count"] or 0
            })
        
        return history
    except Exception as e:
        logger.error(f"History fetch error: {str(e)}")
        raise HTTPException(500, f"Failed to fetch history: {str(e)}")
    
@router.get("/status/{file_id}")
async def get_analysis_status(
    file_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get the status of a background analysis job"""
    try:
        job = db_manager.execute_one(
            "SELECT analysis_status, risk_level, final_score, current_step FROM analysis_jobs WHERE id = ? AND user_id = ?",
            (file_id, current_user["id"])
        )
        if not job:
            # Fallback check for hash
            job = db_manager.execute_one(
                "SELECT id, analysis_status, risk_level, final_score, current_step FROM analysis_jobs WHERE file_hash_sha256 = ? AND user_id = ?",
                (file_id, current_user["id"])
            )
            
        if not job:
            raise HTTPException(404, "Analysis job not found")
            
        return {
            "file_id": file_id,
            "status": job["analysis_status"],
            "risk_level": job["risk_level"],
            "score": job["final_score"],
            "current_step": job["current_step"]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Status check error: {e}")
        raise HTTPException(500, f"Failed to check analysis status: {str(e)}")


