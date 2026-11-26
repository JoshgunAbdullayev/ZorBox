"""
Database management for ZORBOX
Handles database connections, initialization, and repository pattern.

SQLite is configured for Celery-safe concurrent access:
  • WAL journal mode  — allows readers while a writer is active.
  • busy_timeout 15 s — Celery workers wait instead of raising SQLITE_BUSY.
  • synchronous NORMAL — safe under WAL, faster than FULL.
  • cache_size 8 MB   — keeps hot pages in memory.
"""
import sqlite3
import logging
from pathlib import Path
from typing import Optional, Dict, Any, List
from contextlib import contextmanager

from app.config import settings
from app.core.exceptions import DatabaseError

logger = logging.getLogger(__name__)

# ── Shared connection-level PRAGMAs ──────────────────────────────────────────
# WAL mode is persistent (survives close/reopen), so we set it once in
# _configure_wal().  Per-connection PRAGMAs are lightweight and applied in
# _apply_connection_pragmas().

_wal_initialised = False


def _configure_wal(db_path: Path) -> None:
    """Ensure WAL journal mode is active (idempotent, called once)."""
    global _wal_initialised
    if _wal_initialised:
        return
    try:
        conn = sqlite3.connect(str(db_path), timeout=15)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA wal_autocheckpoint = 1000")
        conn.close()
        _wal_initialised = True
        logger.info("SQLite WAL mode enabled for %s", db_path)
    except sqlite3.Error as exc:
        logger.error("Failed to enable WAL: %s", exc)


def _apply_connection_pragmas(conn: sqlite3.Connection) -> None:
    """Set per-connection PRAGMAs for performance & safety."""
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA busy_timeout = 15000")   # 15 s wait on lock
    conn.execute("PRAGMA cache_size = -8000")      # 8 MB page cache


class DatabaseManager:
    """Manages database connections with context manager support"""
    
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or settings.DB_PATH
        self._connection: Optional[sqlite3.Connection] = None
        # Ensure WAL is enabled on first use
        _configure_wal(self.db_path)
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections (read-write)"""
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15)
            conn.row_factory = sqlite3.Row
            _apply_connection_pragmas(conn)
            yield conn
            conn.commit()
        except sqlite3.Error as e:
            if conn:
                conn.rollback()
            logger.error(f"Database error: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
        finally:
            if conn:
                conn.close()
    
    @contextmanager
    def get_read_connection(self):
        """Context manager for READ-ONLY database connections (no commit)"""
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15)
            conn.row_factory = sqlite3.Row
            _apply_connection_pragmas(conn)
            yield conn
        except sqlite3.Error as e:
            logger.error(f"Database read error: {e}")
            raise DatabaseError(f"Database read failed: {str(e)}")
        finally:
            if conn:
                conn.close()

    def execute(self, query: str, params: tuple = ()) -> List[sqlite3.Row]:
        """Execute a SELECT query and return results"""
        with self.get_read_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return cursor.fetchall()
    
    def execute_one(self, query: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        """Execute a SELECT query and return one result"""
        with self.get_read_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            result = cursor.fetchone()
            return result
    
    def execute_write(self, query: str, params: tuple = ()) -> int:
        """Execute an INSERT/UPDATE/DELETE query and return rowcount"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return cursor.rowcount


def init_db() -> None:
    """Creates database and sets up tables"""
    db_manager = DatabaseManager()
    
    with db_manager.get_connection() as conn:
        cursor = conn.cursor()
        
        # Analysis jobs table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_jobs (
                id TEXT PRIMARY KEY,
                filename TEXT,
                file_hash_sha256 TEXT,
                file_size INTEGER,
                file_type TEXT,
                upload_time TEXT,
                analysis_status TEXT,
                risk_level TEXT,
                final_score INTEGER,
                user_id TEXT,
                current_step TEXT DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Analysis results table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_results (
                job_id TEXT PRIMARY KEY,
                result_json TEXT,
                yara_matches INTEGER,
                threats_count INTEGER,
                heuristic_score INTEGER,
                user_id TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (job_id) REFERENCES analysis_jobs(id)
            )
        """)
        
        # Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                first_name TEXT NOT NULL,
                last_name TEXT NOT NULL,
                is_active INTEGER DEFAULT 1,
                is_verified INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP,
                failed_login_attempts INTEGER DEFAULT 0,
                locked_until TIMESTAMP
            )
        """)
        
        # Create indexes
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        
        # Sessions table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL,
                last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ip_address TEXT,
                user_agent TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON user_sessions(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON user_sessions(token_hash)")
        
        # Reviews table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reviews (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                user_email TEXT NOT NULL,
                user_name TEXT NOT NULL,
                rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
                comment TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_approved INTEGER DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reviews_user_id ON reviews(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reviews_created_at ON reviews(created_at DESC)")
        
        # Migration: Add user_id columns if they don't exist
        try:
            cursor.execute("ALTER TABLE analysis_jobs ADD COLUMN user_id TEXT")
            logger.info("Added user_id column to analysis_jobs table")
        except sqlite3.OperationalError as e:
            if "duplicate column name" not in str(e).lower():
                logger.warning(f"Could not add user_id to analysis_jobs: {e}")
        
        try:
            cursor.execute("ALTER TABLE analysis_jobs ADD COLUMN current_step TEXT DEFAULT 'pending'")
            logger.info("Added current_step column to analysis_jobs table")
        except sqlite3.OperationalError as e:
            if "duplicate column name" not in str(e).lower():
                logger.warning(f"Could not add current_step to analysis_jobs: {e}")
        
        try:
            # SQLite doesn't support DEFAULT CURRENT_TIMESTAMP for ALTER TABLE ADD COLUMN
            cursor.execute("ALTER TABLE analysis_jobs ADD COLUMN updated_at TIMESTAMP")
            logger.info("Added updated_at column to analysis_jobs table")
        except sqlite3.OperationalError as e:
            if "duplicate column name" not in str(e).lower():
                logger.warning(f"Could not add updated_at to analysis_jobs: {e}")
        
        # Create/Recreate update trigger
        try:
            cursor.execute("DROP TRIGGER IF EXISTS update_analysis_jobs_timestamp")
            cursor.execute("""
                CREATE TRIGGER update_analysis_jobs_timestamp 
                AFTER UPDATE ON analysis_jobs
                BEGIN
                    UPDATE analysis_jobs SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
                END;
            """)
            logger.info("Created update_analysis_jobs_timestamp trigger")
        except sqlite3.OperationalError as e:
            logger.warning(f"Could not create update trigger: {e}")

        try:
            cursor.execute("ALTER TABLE analysis_results ADD COLUMN user_id TEXT")
            logger.info("Added user_id column to analysis_results table")
        except sqlite3.OperationalError as e:
            if "duplicate column name" not in str(e).lower():
                logger.warning(f"Could not add user_id to analysis_results: {e}")

        # Migration: rename ai_score → heuristic_score in analysis_results
        try:
            cursor.execute("ALTER TABLE analysis_results RENAME COLUMN ai_score TO heuristic_score")
            logger.info("Renamed column ai_score → heuristic_score in analysis_results")
        except sqlite3.OperationalError as e:
            msg = str(e).lower()
            # "no such column" means either already renamed or never existed — both are fine
            if "no such column" not in msg and "duplicate column" not in msg:
                logger.warning(f"Could not rename ai_score → heuristic_score: {e}")
        
        # Create indexes for user_id
        try:
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_analysis_jobs_user_id ON analysis_jobs(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_analysis_results_user_id ON analysis_results(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_analysis_jobs_hash ON analysis_jobs(file_hash_sha256)")
        except sqlite3.OperationalError as e:
            logger.warning(f"Could not create user_id indexes: {e}")
        
        logger.info("Database initialized successfully")
    
    # Initialize chat tables
    try:
        from app.ai.chat_db import init_chat_tables
        init_chat_tables(settings.DB_PATH)
        logger.info("Chat database tables initialized")
    except Exception as e:
        logger.warning(f"Could not initialize chat tables: {e}")


# Alias for backward compatibility
init_database = init_db


# Global database manager instance
db_manager = DatabaseManager()

