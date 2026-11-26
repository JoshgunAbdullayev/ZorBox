"""
Authentication service - handles user authentication and authorization
"""
import logging
import uuid
from typing import Optional, Dict, Any
from datetime import datetime, timedelta

from app.core.database import db_manager
from app.core.security import hash_password, verify_password, create_access_token
from app.core.exceptions import AuthenticationError
from app.config import settings

logger = logging.getLogger(__name__)


class AuthService:
    """Service for authentication operations"""
    
    def register_user(
        self,
        email: str,
        password: str,
        first_name: str,
        last_name: str
    ) -> Dict[str, Any]:
        """Register a new user"""
        # Validate email format
        if "@" not in email or "." not in email.split("@")[1]:
            raise AuthenticationError("Invalid email format")
        
        # Validate password strength
        if len(password) < 8:
            raise AuthenticationError("Password must be at least 8 characters long")
        
        # Check if user already exists
        existing_user = db_manager.execute_one(
            "SELECT id FROM users WHERE email = ?",
            (email.lower(),)
        )
        
        if existing_user:
            raise AuthenticationError("User with this email already exists")
        
        # Create new user
        user_id = str(uuid.uuid4())
        password_hash = hash_password(password)
        
        db_manager.execute_write(
            """INSERT INTO users (id, email, password_hash, first_name, last_name, is_active, is_verified)
               VALUES (?, ?, ?, ?, ?, 1, 0)""",
            (user_id, email.lower(), password_hash, first_name, last_name)
        )
        
        logger.info(f"New user registered: {email}")
        
        return {
            "id": user_id,
            "email": email,
            "first_name": first_name,
            "last_name": last_name
        }
    
    def authenticate_user(self, email: str, password: str) -> Dict[str, Any]:
        """Authenticate user and return token"""
        # Get user by email
        user = db_manager.execute_one(
            "SELECT id, email, password_hash, first_name, last_name, is_active, failed_login_attempts, locked_until FROM users WHERE email = ?",
            (email.lower(),)
        )
        
        if not user:
            # Prevent timing attacks by always doing a hash comparison
            # This is a valid bcrypt hash of a dummy password
            _DUMMY_HASH = "$2b$12$K6pUlGa7cU8hOvV5K5bqLOXuFpyb2KGQS6wJGOmm9A8x5kXKmx5VW"
            try:
                verify_password(password, _DUMMY_HASH)
            except Exception:
                pass
            raise AuthenticationError("Invalid email or password")
        
        # Check if account is locked
        if user["locked_until"]:
            lock_time = datetime.fromisoformat(user["locked_until"])
            if datetime.now() < lock_time:
                raise AuthenticationError("Account is locked. Please try again later.")
            else:
                # Unlock account
                db_manager.execute_write(
                    "UPDATE users SET locked_until = NULL, failed_login_attempts = 0 WHERE id = ?",
                    (user["id"],)
                )
        
        # Verify password
        if not verify_password(password, user["password_hash"]):
            # Increment failed login attempts
            failed_attempts = (user["failed_login_attempts"] or 0) + 1
            if failed_attempts >= 5:
                # Lock account for 30 minutes
                lock_until = (datetime.now() + timedelta(minutes=30)).isoformat()
                db_manager.execute_write(
                    "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                    (failed_attempts, lock_until, user["id"])
                )
                raise AuthenticationError("Too many failed login attempts. Account locked for 30 minutes.")
            else:
                db_manager.execute_write(
                    "UPDATE users SET failed_login_attempts = ? WHERE id = ?",
                    (failed_attempts, user["id"])
                )
            raise AuthenticationError("Invalid email or password")
        
        # Check if user is active
        if not user["is_active"]:
            raise AuthenticationError("User account is inactive")
        
        # Reset failed login attempts on successful login
        db_manager.execute_write(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login = ? WHERE id = ?",
            (datetime.now().isoformat(), user["id"])
        )
        
        # Create access token
        token_data = {"sub": user["id"], "email": user["email"]}
        access_token = create_access_token(token_data)
        
        # Store session
        session_id = str(uuid.uuid4())
        db_manager.execute_write(
            """INSERT INTO user_sessions (id, user_id, token_hash, expires_at, created_at, last_activity)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session_id, user["id"], access_token[:50], 
             (datetime.now() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).isoformat(),
             datetime.now().isoformat(), datetime.now().isoformat())
        )
        
        logger.info(f"User authenticated: {email}")
        
        return {
            "token": access_token,
            "user": {
                "id": user["id"],
                "email": user["email"],
                "first_name": user["first_name"],
                "last_name": user["last_name"]
            }
        }
    
    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Get user by ID"""
        user = db_manager.execute_one(
            "SELECT id, email, first_name, last_name, is_active FROM users WHERE id = ?",
            (user_id,)
        )
        
        if not user:
            return None
        
        return {
            "id": user["id"],
            "email": user["email"],
            "first_name": user["first_name"],
            "last_name": user["last_name"]
        }

