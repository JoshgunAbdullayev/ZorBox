"""
ZORBOX Chat AI Database Module
Standalone database functions for chat functionality
"""
import sqlite3
import logging
from typing import Optional, List, Dict, Any
from pathlib import Path

logger = logging.getLogger(__name__)

def init_chat_tables(db_path: Path) -> None:
    """
    Initialize chat database tables
    
    Args:
        db_path: Path to SQLite database file
    """
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    
    # Create chat_sessions table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS chat_sessions (
            id TEXT PRIMARY KEY,
            title TEXT,
            language TEXT DEFAULT 'ru',
            file_id TEXT,
            user_id TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    
    # Add file_id column if it doesn't exist (migration)
    try:
        cursor.execute("ALTER TABLE chat_sessions ADD COLUMN file_id TEXT")
        logger.info("Added file_id column to chat_sessions table")
    except sqlite3.OperationalError as e:
        if "duplicate column name" not in str(e).lower():
            logger.warning(f"Could not add file_id column: {e}")
    
    # Add user_id column if it doesn't exist (migration)
    try:
        cursor.execute("ALTER TABLE chat_sessions ADD COLUMN user_id TEXT")
        logger.info("Added user_id column to chat_sessions table")
    except sqlite3.OperationalError as e:
        if "duplicate column name" not in str(e).lower():
            logger.warning(f"Could not add user_id column: {e}")
    
    # Create chat_history table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS chat_history (
            id TEXT PRIMARY KEY,
            session_id TEXT,
            user_message TEXT,
            ai_response TEXT,
            language TEXT DEFAULT 'ru',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (session_id) REFERENCES chat_sessions(id)
        )
    """)
    
    conn.commit()
    conn.close()
    logger.info("Chat database tables initialized")

def create_chat_session(
    db_path: Path,
    session_id: str,
    title: str,
    language: str = "ru",
    file_id: Optional[str] = None,
    user_id: Optional[str] = None
) -> None:
    """
    Create a new chat session
    
    Args:
        db_path: Path to SQLite database file
        session_id: Unique session identifier
        title: Session title
        language: Language code ('ru', 'az', 'en')
        file_id: Optional file ID associated with session
        user_id: Optional user ID associated with session
    """
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO chat_sessions (id, title, language, file_id, user_id)
        VALUES (?, ?, ?, ?, ?)
    """, (session_id, title, language, file_id, user_id))
    conn.commit()
    conn.close()
    logger.info(f"Created chat session: {session_id}")

def get_chat_history(db_path: Path, session_id: str) -> List[Dict[str, Any]]:
    """
    Get chat history for a session
    
    Args:
        db_path: Path to SQLite database file
        session_id: Session identifier
        
    Returns:
        List of message dictionaries with user_message, ai_response, created_at
    """
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
        SELECT user_message, ai_response, created_at
        FROM chat_history
        WHERE session_id = ?
        ORDER BY created_at
    """, (session_id,))
    history = []
    for row in cursor.fetchall():
        history.append({
            "user_message": row["user_message"],
            "ai_response": row["ai_response"],
            "created_at": row["created_at"]
        })
    conn.close()
    return history

def save_chat_message(
    db_path: Path,
    chat_id: str,
    session_id: str,
    user_message: str,
    ai_response: str,
    language: str = "ru"
) -> None:
    """
    Save a chat message to history
    
    Args:
        db_path: Path to SQLite database file
        chat_id: Unique message identifier
        session_id: Session identifier
        user_message: User's message
        ai_response: AI's response
        language: Language code
    """
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO chat_history (id, session_id, user_message, ai_response, language)
        VALUES (?, ?, ?, ?, ?)
    """, (chat_id, session_id, user_message, ai_response, language))
    conn.commit()
    conn.close()

def update_session(
    db_path: Path,
    session_id: str,
    file_id: Optional[str] = None
) -> None:
    """
    Update chat session timestamp and optionally file_id
    
    Args:
        db_path: Path to SQLite database file
        session_id: Session identifier
        file_id: Optional file ID to update
    """
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    if file_id:
        cursor.execute("""
            UPDATE chat_sessions SET updated_at = CURRENT_TIMESTAMP, file_id = ? WHERE id = ?
        """, (file_id, session_id))
    else:
        cursor.execute("""
            UPDATE chat_sessions SET updated_at = CURRENT_TIMESTAMP WHERE id = ?
        """, (session_id,))
    conn.commit()
    conn.close()

def get_chat_sessions(db_path: Path, user_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    """
    Get list of chat sessions
    
    Args:
        db_path: Path to SQLite database file
        user_id: Optional user ID to filter sessions
        limit: Maximum number of sessions to return
        
    Returns:
        List of session dictionaries
    """
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    if user_id:
        cursor.execute("""
            SELECT id, title, language, file_id, created_at, updated_at
            FROM chat_sessions
            WHERE user_id = ?
            ORDER BY updated_at DESC
            LIMIT ?
        """, (user_id, limit))
    else:
        cursor.execute("""
            SELECT id, title, language, file_id, created_at, updated_at
            FROM chat_sessions
            ORDER BY updated_at DESC
            LIMIT ?
        """, (limit,))
    
    sessions = []
    for row in cursor.fetchall():
        sessions.append({
            "id": row["id"],
            "title": row["title"],
            "language": row["language"],
            "file_id": row["file_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"]
        })
    conn.close()
    return sessions

def get_chat_session(db_path: Path, session_id: str, user_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Get a specific chat session
    
    Args:
        db_path: Path to SQLite database file
        session_id: Session identifier
        user_id: Optional user ID to verify ownership
        
    Returns:
        Session dictionary or None if not found
    """
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    if user_id:
        cursor.execute("""
            SELECT id, title, language, file_id, user_id, created_at, updated_at
            FROM chat_sessions
            WHERE id = ? AND user_id = ?
        """, (session_id, user_id))
    else:
        cursor.execute("""
            SELECT id, title, language, file_id, user_id, created_at, updated_at
            FROM chat_sessions
            WHERE id = ?
        """, (session_id,))
    
    row = cursor.fetchone()
    conn.close()
    
    if row:
        # sqlite3.Row doesn't have .get() method, use direct access with try/except
        user_id = None
        try:
            user_id = row["user_id"]
        except (KeyError, IndexError):
            pass
        
        return {
            "id": row["id"],
            "title": row["title"],
            "language": row["language"],
            "file_id": row["file_id"],
            "user_id": user_id,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"]
        }
    return None

def delete_chat_session(db_path: Path, session_id: str) -> None:
    """
    Delete a chat session and its history
    
    Args:
        db_path: Path to SQLite database file
        session_id: Session identifier to delete
    """
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("DELETE FROM chat_history WHERE session_id = ?", (session_id,))
    cursor.execute("DELETE FROM chat_sessions WHERE id = ?", (session_id,))
    conn.commit()
    conn.close()
    logger.info(f"Deleted chat session: {session_id}")

