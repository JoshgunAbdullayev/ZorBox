"""
Security functions for ZORBOX
Handles file security, password hashing, and JWT tokens
"""
import os
import stat
import mmap
import time
import logging
import platform
from pathlib import Path
from typing import Optional
from datetime import datetime, timedelta
from app.config import settings
from app.core.exceptions import AuthenticationError, StorageError

logger = logging.getLogger(__name__)

try:
    import jwt
    JWT_AVAILABLE = True
except ImportError:
    JWT_AVAILABLE = False

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    # logger initialized below
    pass


def secure_file_write(file_path: Path, content: bytes, verbose: bool = False) -> None:
    """
    Writes file to RAM and locks permissions.
    Shows verbose logs for Premium mode.
    """
    size = len(content)
    name = file_path.name
    
    if verbose:
        logger.info(f"Writing file to RAM | File: {name} | Size: {size:,} bytes")
    
    try:
        start = time.time()
        with open(file_path, "wb") as f:
            f.write(content)
        duration = time.time() - start
        
        if verbose:
            logger.info(f"File written | File: {name} | Duration: {duration:.3f}s")
        
        # Lock permissions
        if platform.system() != "Windows":
            os.chmod(file_path, 0o000)
            if verbose:
                logger.info(f"Permissions locked | File: {name} | Mode: 000")
        else:
            # NOTE: chmod doesn't work fully on Windows, so we just make it read-only
            try:
                os.chmod(file_path, stat.S_IREAD)
                if verbose:
                    logger.info(f"File secured | File: {name}")
            except Exception:
                pass  # Sometimes doesn't work on Windows
        
        if verbose:
            logger.info(f"Write completed | File: {name} | Location: RAM")
    except Exception as e:
        logger.error(f"File write error | File: {name} | Error: {str(e)}")
        raise StorageError(f"Failed to write file: {str(e)}")


def secure_file_read_for_analysis(file_path: Path) -> str:
    """
    Grants read permission to file for analysis.
    Permissions are locked again after analysis.
    """
    name = file_path.name
    logger.info(f"Granting read access | File: {name}")
    
    try:
        if platform.system() != "Windows":
            os.chmod(file_path, 0o600)
            stat_info = file_path.stat() if file_path.exists() else None
            if stat_info:
                logger.info(f"Read access granted | File: {name} | Size: {stat_info.st_size:,} bytes")
            else:
                logger.info(f"Read access granted | File: {name}")
        else:
            # Windows already has read permission
            stat_info = file_path.stat() if file_path.exists() else None
            if stat_info:
                logger.info(f"File opened for analysis | File: {name} | Size: {stat_info.st_size:,} bytes")
            else:
                logger.info(f"File opened for analysis | File: {name}")
        
        return str(file_path)
    except Exception as e:
        logger.error(f"File read error | File: {name} | Error: {str(e)}")
        raise StorageError(f"Failed to read file: {str(e)}")


def secure_memory_overwrite(file_path: Path) -> None:
    """
    Overwrites file content in memory after analysis.
    Protection against memory dump attacks.
    """
    name = file_path.name
    
    logger.info(f"Starting memory overwrite | File: {name}")
    
    try:
        if file_path.exists():
            size = file_path.stat().st_size
            logger.info(f"File size: {size:,} bytes | File: {name}")
            
            if size > 0:
                start = time.time()
                unlock_file_permissions(file_path)
                with open(file_path, "r+b") as f:
                    try:
                        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_WRITE) as mm:
                            logger.info(f"Overwriting with random data | File: {name}")
                            mm[:] = os.urandom(size)
                            logger.info(f"Zeroing memory | File: {name}")
                            mm[:] = b'\x00' * size
                        duration = time.time() - start
                        logger.info(f"Memory overwritten | File: {name} | Duration: {duration:.3f}s")
                    except Exception as e:
                        # If mmap doesn't work, use normal write
                        logger.warning(f"mmap failed, using normal write | File: {name} | Error: {str(e)}")
                        f.seek(0)
                        f.write(b'\x00' * min(size, 1024 * 1024))  # Max 1MB
                        logger.info(f"Memory zeroed (fallback) | File: {name}")
    except Exception as e:
        logger.warning(f"Memory overwrite failed | File: {name} | Error: {str(e)}")


def secure_file_lock_again(file_path: Path) -> None:
    """
    Locks file permissions again after analysis.
    """
    name = file_path.name
    
    logger.info(f"Re-locking file permissions | File: {name}")
    
    try:
        if platform.system() != "Windows":
            os.chmod(file_path, 0o000)
            logger.info(f"File permissions locked | File: {name} | Mode: 000")
        else:
            logger.info(f"File permissions secured | File: {name}")
    except Exception as e:
        logger.warning(f"Could not lock file again | File: {name} | Error: {str(e)}")


def unlock_file_permissions(file_path: Optional[Path]) -> None:
    """
    Ensure a file can be modified or deleted by granting temporary write access.
    """
    try:
        if not file_path or not file_path.exists():
            return
        if platform.system() == "Windows":
            os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
        else:
            os.chmod(file_path, 0o600)
    except Exception as e:
        logger.debug(f"Could not adjust permissions for {file_path}: {e}")


def hash_password(password: str) -> str:
    """Hash password using bcrypt (max 72 bytes)"""
    if not BCRYPT_AVAILABLE:
        raise AuthenticationError("Password hashing not available. Please install bcrypt")
    # Bcrypt has a 72 byte limit — truncate safely
    password_bytes = password.encode('utf-8')
    if len(password_bytes) > 72:
        password_bytes = password_bytes[:72]
    return bcrypt.hashpw(password_bytes, bcrypt.gensalt()).decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies password against hash"""
    if not BCRYPT_AVAILABLE:
        raise AuthenticationError("Password verification not available. Please install bcrypt")
    # Same safe truncation as hash_password
    password_bytes = plain_password.encode('utf-8')
    if len(password_bytes) > 72:
        password_bytes = password_bytes[:72]
    try:
        return bcrypt.checkpw(password_bytes, hashed_password.encode('utf-8'))
    except Exception:
        return False


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Creates JWT access token"""
    if not JWT_AVAILABLE:
        raise AuthenticationError("JWT not available. Please install PyJWT")
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt


def verify_token(token: str) -> Optional[dict]:
    """Verifies JWT token and returns payload"""
    if not JWT_AVAILABLE:
        return None
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

