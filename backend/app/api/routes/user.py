"""
User management routes
"""
import uuid
import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Form, Depends, Query, status

from app.dependencies import get_current_user
from app.core.database import db_manager
from app.core.security import hash_password, verify_password
from app.core.exceptions import AuthenticationError

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/profile")
async def get_user_profile(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Get current user's profile information"""
    try:
        user = db_manager.execute_one(
            """SELECT id, email, first_name, last_name, is_active, created_at, last_login
               FROM users WHERE id = ?""",
            (current_user["id"],)
        )
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        return {
            "id": user["id"],
            "email": user["email"],
            "first_name": user["first_name"],
            "last_name": user["last_name"],
            "is_active": bool(user["is_active"]),
            "created_at": user["created_at"],
            "last_login": user["last_login"]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get user profile error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch user profile")


@router.put("/profile")
async def update_user_profile(
    first_name: Optional[str] = Form(None),
    last_name: Optional[str] = Form(None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Update user profile (name only, email cannot be changed)"""
    try:
        updates = []
        params = []
        
        if first_name is not None:
            if len(first_name.strip()) < 2:
                raise HTTPException(status_code=400, detail="First name must be at least 2 characters")
            updates.append("first_name = ?")
            params.append(first_name.strip())
        
        if last_name is not None:
            if len(last_name.strip()) < 2:
                raise HTTPException(status_code=400, detail="Last name must be at least 2 characters")
            updates.append("last_name = ?")
            params.append(last_name.strip())
        
        if not updates:
            raise HTTPException(status_code=400, detail="No fields to update")
        
        params.append(current_user["id"])
        query = f"UPDATE users SET {', '.join(updates)} WHERE id = ?"
        db_manager.execute_write(query, tuple(params))
        
        logger.info(f"User profile updated: {current_user['email']}")
        return {"message": "Profile updated successfully"}
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update user profile error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to update profile")


@router.post("/change-password")
async def change_password(
    current_password: str = Form(...),
    new_password: str = Form(...),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Change user password"""
    try:
        # Validate new password
        if len(new_password) < 8:
            raise HTTPException(status_code=400, detail="New password must be at least 8 characters long")
        
        # Get current password hash
        user = db_manager.execute_one(
            "SELECT password_hash FROM users WHERE id = ?",
            (current_user["id"],)
        )
        
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        
        # Verify current password
        if not verify_password(current_password, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect")
        
        # Hash new password
        new_password_hash = hash_password(new_password)
        
        # Update password
        db_manager.execute_write(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_password_hash, current_user["id"])
        )
        
        logger.info(f"Password changed for user: {current_user['email']}")
        return {"message": "Password changed successfully"}
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Change password error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to change password")


@router.get("/statistics")
async def get_user_statistics(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Get user statistics"""
    try:
        # Get total analyses
        try:
            stats = db_manager.execute_one(
                """SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN LOWER(risk_level) LIKE '%critical%' OR LOWER(risk_level) LIKE '%big risk%' THEN 1 ELSE 0 END) as critical,
                    SUM(CASE WHEN LOWER(risk_level) = 'high' THEN 1 ELSE 0 END) as high,
                    SUM(CASE WHEN LOWER(risk_level) = 'medium' THEN 1 ELSE 0 END) as medium,
                    SUM(CASE WHEN LOWER(risk_level) = 'low' OR LOWER(risk_level) = 'clean' OR LOWER(risk_level) = 'very low' THEN 1 ELSE 0 END) as low
                FROM analysis_jobs 
                WHERE user_id = ? OR user_id IS NULL""",
                (current_user["id"],)
            )
        except Exception:
            # If user_id column doesn't exist yet, count all
            stats = db_manager.execute_one(
                """SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN LOWER(risk_level) LIKE '%critical%' OR LOWER(risk_level) LIKE '%big risk%' THEN 1 ELSE 0 END) as critical,
                    SUM(CASE WHEN LOWER(risk_level) = 'high' THEN 1 ELSE 0 END) as high,
                    SUM(CASE WHEN LOWER(risk_level) = 'medium' THEN 1 ELSE 0 END) as medium,
                    SUM(CASE WHEN LOWER(risk_level) = 'low' OR LOWER(risk_level) = 'clean' OR LOWER(risk_level) = 'very low' THEN 1 ELSE 0 END) as low
                FROM analysis_jobs"""
            )
        
        return {
            "total_analyses": stats["total"] or 0,
            "critical": stats["critical"] or 0,
            "high": stats["high"] or 0,
            "medium": stats["medium"] or 0,
            "low": stats["low"] or 0
        }
    except Exception as e:
        logger.error(f"Get user statistics error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch statistics")

