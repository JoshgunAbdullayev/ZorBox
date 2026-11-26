"""Page routes for ZORBOX backend JSON endpoints."""
from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "ZORBOX - Malware Analysis Platform"}


@router.get("/")
async def read_root():
    """Root endpoint for the backend API"""
    return {
        "status": "ok",
        "service": "ZORBOX - Malware Analysis Platform",
        "message": "Backend API is running",
    }

