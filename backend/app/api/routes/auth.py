"""
Authentication routes
"""
from fastapi import APIRouter, Form, HTTPException, status, Depends
from fastapi.responses import JSONResponse

from app.config import settings
from app.dependencies import get_current_user
from app.services.auth_service import AuthService
from app.core.exceptions import AuthenticationError
import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)

router = APIRouter()
auth_service = AuthService()


@router.post("/register")
async def register(
    email: str = Form(...),
    password: str = Form(...),
    first_name: str = Form(...),
    last_name: str = Form(...)
):
    """Register a new user"""
    try:
        user = auth_service.register_user(email, password, first_name, last_name)
        return {"status": "success", "message": "User registered successfully", "user": user}
    except AuthenticationError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        logger.exception(f"Registration error: {str(e)}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Registration failed: {str(e)}")


@router.post("/login")
async def login(
    email: str = Form(...),
    password: str = Form(...),
    remember: bool = Form(False)
):
    """Login user"""
    try:
        result = auth_service.authenticate_user(email, password)
        response = JSONResponse(content={
            "status": "success",
            "message": "Login successful",
            "token": result["token"],
            "user": result["user"]
        })
        
        # Always set the auth cookie on successful login so browser navigation to "/"
        # can be authenticated server-side.
        # NOTE: secure=False is intentional — the app is served over plain HTTP in
        # development.  Set secure=True only when running behind HTTPS in production.
        cookie_max_age = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60  # seconds
        response.set_cookie(
            key="auth_token",
            value=result["token"],
            max_age=cookie_max_age,
            httponly=False,   # Must be readable by JS so auth.js can also manage it
            secure=False,     # Allow HTTP (dev); change to True behind HTTPS in prod
            samesite="lax",
        )

        return response
    except AuthenticationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except Exception as e:
        logger.exception(f"Login error: {str(e)}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Login failed: {str(e)}")


@router.get("/verify")
async def verify_token_endpoint(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Verify authentication token"""
    return {
        "status": "success",
        "message": "Token is valid",
        "user": current_user
    }


@router.post("/logout")
async def logout(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Logout user"""
    response = JSONResponse(content={"status": "success", "message": "Logged out successfully"})
    response.delete_cookie(key="auth_token")
    return response

