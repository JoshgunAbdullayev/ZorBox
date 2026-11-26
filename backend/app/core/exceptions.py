"""
Custom exceptions for ZORBOX
"""
from typing import Optional


class ZorboxException(Exception):
    """Base exception for ZORBOX"""
    pass


class AuthenticationError(ZorboxException):
    """Authentication related errors"""
    pass


class FileValidationError(ZorboxException):
    """File validation errors"""
    pass


class AnalysisError(ZorboxException):
    """Analysis related errors"""
    pass


class DatabaseError(ZorboxException):
    """Database related errors"""
    pass


class StorageError(ZorboxException):
    """Storage related errors"""
    pass


class ConfigurationError(ZorboxException):
    """Configuration related errors"""
    pass

