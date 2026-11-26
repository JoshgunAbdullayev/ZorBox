"""Chat routes — AI chat powered by Google Gemini (with LLaMA fallback)."""
import json
import re
import uuid
import asyncio
import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Form, Depends

from app.dependencies import get_current_user
from app.core.database import db_manager
from app.config import settings

router = APIRouter()
logger = logging.getLogger(__name__)

# ── Validation ───────────────────────────────────────────────────────────────
# file_id must be a UUID-4 — reject anything else so that arbitrary paths
# cannot be smuggled into the JSON-lookup.
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _validate_file_id(file_id: Optional[str]) -> Optional[str]:
    """Return *file_id* only if it is a valid UUID-4, else ``None``."""
    if file_id and _UUID4_RE.match(file_id):
        return file_id
    return None


def _load_analysis_report(file_id: str) -> Optional[Dict[str, Any]]:
    """Load the completed JSON analysis report for *file_id*."""
    result_file = settings.RESULTS_DIR / f"{file_id}.json"
    if not result_file.exists():
        return None
    try:
        with open(result_file, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        logger.warning("Failed to load analysis report %s: %s", file_id, exc)
        return None


def _chat_db_imports():
    """Lazy import of chat-db helpers so startup is not blocked."""
    from app.ai.chat_db import (
        create_chat_session,
        get_chat_history,
        save_chat_message,
        update_session,
        get_chat_session,
        get_chat_sessions,
        delete_chat_session,
    )
    return (
        create_chat_session, get_chat_history, save_chat_message,
        update_session, get_chat_session, get_chat_sessions,
        delete_chat_session,
    )


async def _ask_gemini(
    messages: list,
    analysis_data: Optional[Dict[str, Any]],
    language: str,
) -> str:
    """Send *messages* to Gemini; fall back to LLaMA on failure."""
    from app.ai.gemini_integration import get_gemini_client

    client = get_gemini_client()
    if client is not None:
        try:
            return await asyncio.to_thread(
                client.chat, messages, analysis_json=analysis_data, language=language,
            )
        except Exception as exc:
            logger.warning("Gemini failed, falling back to LLaMA: %s", exc)

    # ── LLaMA fallback ───────────────────────────────────────────────────
    from app.ai.local_llama import chat_with_llama
    return await asyncio.to_thread(chat_with_llama, messages, language, max_tokens=320)


@router.post("/chat")
async def chat_with_ai(
    message: str = Form(...),
    session_id: Optional[str] = Form(None),
    language: str = Form("ru"),
    file_id: Optional[str] = Form(None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Chat with AI — uses Gemini with optional file-analysis context."""
    try:
        (
            create_chat_session, get_chat_history, save_chat_message,
            update_session, get_chat_session, _get_sessions,
            _delete_session,
        ) = _chat_db_imports()

        user_id = current_user["id"]
        file_id = _validate_file_id(file_id)

        # ── Session management ───────────────────────────────────────
        if not session_id:
            session_id = str(uuid.uuid4())
            title = message[:50] if len(message) > 50 else message
            create_chat_session(
                settings.DB_PATH, session_id, title, language, file_id, user_id,
            )
        else:
            session = get_chat_session(settings.DB_PATH, session_id, user_id)
            if not session:
                raise HTTPException(404, "Chat session not found")
            if file_id:
                update_session(settings.DB_PATH, session_id, file_id)

        # ── Collect conversation history (last 5 turns) ──────────────
        history = get_chat_history(settings.DB_PATH, session_id)
        messages: list = []
        for msg in history[-5:]:
            messages.append({"role": "user", "content": msg["user_message"][:1000]})
            messages.append({"role": "assistant", "content": msg["ai_response"][:1000]})
        messages.append({"role": "user", "content": message[:2000]})

        # ── Load analysis report if file_id was supplied ─────────────
        analysis_data: Optional[Dict[str, Any]] = None
        if file_id:
            analysis_data = _load_analysis_report(file_id)
            if analysis_data:
                logger.info("Injecting analysis context for file %s", file_id)

        # ── Call Gemini (with LLaMA fallback) ────────────────────────
        ai_response = await _ask_gemini(messages, analysis_data, language)

        # ── Persist ──────────────────────────────────────────────────
        chat_id = str(uuid.uuid4())
        save_chat_message(
            settings.DB_PATH, chat_id, session_id, message, ai_response, language,
        )

        return {"response": ai_response, "session_id": session_id}

    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Chat error: %s", exc, exc_info=True)
        raise HTTPException(500, f"Chat failed: {exc}")


@router.get("/chat/sessions")
async def get_chat_sessions_endpoint(
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get chat sessions for current user"""
    try:
        from app.ai.chat_db import get_chat_sessions
        sessions = get_chat_sessions(settings.DB_PATH, current_user["id"], limit=50)
        return sessions
    except Exception as e:
        logger.error(f"Get chat sessions error: {e}")
        raise HTTPException(500, f"Failed to get chat sessions: {str(e)}")


@router.get("/chat/history/{session_id}")
async def get_chat_history_endpoint(
    session_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Get chat history for a session"""
    try:
        from app.ai.chat_db import get_chat_history, get_chat_session

        # Verify session belongs to user
        session = get_chat_session(settings.DB_PATH, session_id, current_user["id"])
        if not session:
            raise HTTPException(404, "Chat session not found")
        
        history = get_chat_history(settings.DB_PATH, session_id)
        return history
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get chat history error: {e}")
        raise HTTPException(500, f"Failed to get chat history: {str(e)}")


@router.delete("/chat/session/{session_id}")
async def delete_chat_session_endpoint(
    session_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Delete a chat session"""
    try:
        from app.ai.chat_db import delete_chat_session, get_chat_session

        # Verify session belongs to user
        session = get_chat_session(settings.DB_PATH, session_id, current_user["id"])
        if not session:
            raise HTTPException(404, "Chat session not found")
        
        delete_chat_session(settings.DB_PATH, session_id)
        return {"status": "deleted", "session_id": session_id}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete chat session error: {e}")
        raise HTTPException(500, f"Failed to delete chat session: {str(e)}")

