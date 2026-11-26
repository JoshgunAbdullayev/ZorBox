"""
Configuration management for ZORBOX
Handles all environment variables and settings
"""
import os
import secrets
import tempfile
import platform
from pathlib import Path
from typing import List

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

# Try to import BaseSettings from pydantic-settings or pydantic
try:
    from pydantic_settings import BaseSettings
except ImportError:
    try:
        from pydantic import BaseSettings
    except (ImportError, AttributeError):
        # Fallback: Simple settings class without pydantic
        class BaseSettings:
            def __init__(self, **kwargs):
                for key, value in kwargs.items():
                    setattr(self, key, value)


class Settings(BaseSettings):
    """Application settings and configuration"""
    
    # Application
    APP_NAME: str = "ZORBOX - The Best Malware Analysis Platform"
    APP_VERSION: str = "3.0.0"
    DEBUG: bool = os.getenv("DEBUG", "False").lower() == "true"
    
    # Security
    SECRET_KEY: str = os.getenv("SECRET_KEY", "")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30 * 24 * 60  # 30 days
    
    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ]
    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: List[str] = ["*"]
    CORS_ALLOW_HEADERS: List[str] = ["*"]
    
    # File Upload
    MAX_FILE_SIZE: int = 100 * 1024 * 1024  # 100 MB
    MAX_URL_SIZE: int = 50 * 1024 * 1024  # 50 MB
    REQUEST_TIMEOUT: int = 300  # 5 minutes
    
    # Storage directories (RAM-based, computed via property below)
    
    # Supported file extensions
    SUPPORTED_EXTENSIONS: set = {
        '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js',
        '.elf', '.bin', '.py', '.jar', '.apk', '.zip', '.rar',
        '.7z', '.iso', '.img', '.pdf', '.docx', '.doc', '.xls',
        '.xlsx', '.ppt', '.pptx'
    }
    
    # MIME type mapping
    EXTENSION_MIME_MAP: dict = {
        '.exe': ['application/x-msdownload', 'application/x-dos-executable'],
        '.dll': ['application/x-msdownload'],
        '.pdf': ['application/pdf'],
        '.docx': ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
        '.doc': ['application/msword'],
        '.xlsx': ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
        '.xls': ['application/vnd.ms-excel'],
        '.pptx': ['application/vnd.openxmlformats-officedocument.presentationml.presentation'],
        '.ppt': ['application/vnd.ms-powerpoint'],
        '.zip': ['application/zip', 'application/x-zip-compressed'],
        '.rar': ['application/x-rar-compressed'],
        '.7z': ['application/x-7z-compressed'],
    }
    
    # Directories
    BASE_DIR: Path = Path(__file__).parent.parent
    UPLOAD_DIR: Path = BASE_DIR / "uploads"
    RESULTS_DIR: Path = BASE_DIR / "results"
    LOGS_DIR: Path = BASE_DIR / "logs"
    LOGSFILES_DIR: Path = BASE_DIR / "LogsFiles"
    YARA_RULES_DIR: Path = BASE_DIR / "yara_rules"
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    
    # Database
    DB_PATH: Path = BASE_DIR / "analysis.db"
    
    # RAM Storage
    @property
    def SAMPLE_STORAGE_DIR(self) -> Path:
        """Get RAM-based storage directory"""
        if platform.system() == "Linux":
            ram_dir = Path("/dev/shm/malware_sandbox_uploads")
            if ram_dir.exists():
                return ram_dir
            else:
                return Path(tempfile.gettempdir()) / "malware_sandbox_uploads"
        else:
            return Path(tempfile.gettempdir()) / "malware_sandbox_uploads"
    
    # Sandbox Integrations
    STRELKA_ENABLED: bool = os.getenv("STRELKA_ENABLED", "false").lower() in ("true", "1", "yes", "on")
    STRELKA_URL: str = os.getenv("STRELKA_URL", "http://localhost:8080")
    STRELKA_API_KEY: str = os.getenv("STRELKA_API_KEY", "")
    
    # LLaMA Integration (legacy — kept for fallback)
    LLAMA_URL: str = os.getenv("LLAMA_URL", "http://localhost:1337/v1/chat/completions")

    # Gemini AI Integration
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    # VirusTotal Integration
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    VIRUSTOTAL_ENABLED: bool = os.getenv("VIRUSTOTAL_ENABLED", "false").lower() in ("true", "1", "yes", "on")
    
    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_FORMAT: str = "%(asctime)s | PID:%(process)d | %(levelname)-8s | %(message)s"
    LOG_DATE_FORMAT: str = "%Y-%m-%d %H:%M:%S"
    
    class Config:
        case_sensitive = True
    
    def __init__(self, **kwargs):
        try:
            super().__init__(**kwargs)
        except (TypeError, AttributeError):
            # Fallback if BaseSettings doesn't support __init__
            for key, value in kwargs.items():
                setattr(self, key, value)

        # If SECRET_KEY not set via env, generate one and warn
        import logging as _log
        _logger = _log.getLogger(__name__)
        if not self.SECRET_KEY:
            self.SECRET_KEY = secrets.token_urlsafe(32)
            _logger.critical(
                "SECRET_KEY is not set in .env! A temporary random key was generated. "
                "ALL existing JWT tokens will be INVALID after every server restart. "
                "Set SECRET_KEY in your .env file to fix this."
            )

        # Create directories
        for directory in [
            self.UPLOAD_DIR, self.RESULTS_DIR,
            self.LOGS_DIR, self.LOGSFILES_DIR, self.YARA_RULES_DIR
        ]:
            directory.mkdir(exist_ok=True, parents=True)
        
        # Create RAM storage directory (uses @property, returns Path)
        self.SAMPLE_STORAGE_DIR.mkdir(exist_ok=True, parents=True)


# Global settings instance
settings = Settings()
