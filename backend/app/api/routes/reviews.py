"""
Review routes - user feedback and reviews
"""
import uuid
import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Form, Depends, Query

from app.dependencies import get_current_user
from app.core.database import db_manager

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/reviews")
async def get_reviews(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    """Get all approved reviews"""
    try:
        rows = db_manager.execute(
            """SELECT id, user_id, user_email, user_name, rating, comment, created_at, updated_at
               FROM reviews
               WHERE is_approved = 1
               ORDER BY created_at DESC
               LIMIT ? OFFSET ?""",
            (limit, offset)
        )
        
        reviews = []
        for row in rows:
            reviews.append({
                "id": row["id"],
                "user_id": row["user_id"],
                "user_email": row["user_email"],
                "user_name": row["user_name"],
                "rating": row["rating"],
                "comment": row["comment"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]
            })
        
        # Get total count
        total_row = db_manager.execute_one("SELECT COUNT(*) as total FROM reviews WHERE is_approved = 1")
        total = total_row["total"] if total_row else 0
        
        # Get average rating
        avg_row = db_manager.execute_one("SELECT AVG(rating) as avg_rating FROM reviews WHERE is_approved = 1")
        avg_rating = round(float(avg_row["avg_rating"]) if avg_row and avg_row["avg_rating"] else 0, 2)
        
        return {
            "reviews": reviews,
            "total": total,
            "average_rating": avg_rating,
            "limit": limit,
            "offset": offset
        }
    except Exception as e:
        logger.error(f"Get reviews error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch reviews")


@router.post("/reviews")
async def create_review(
    rating: int = Form(...),
    comment: Optional[str] = Form(None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Create a new review"""
    try:
        # Validate rating
        if rating < 1 or rating > 5:
            raise HTTPException(status_code=400, detail="Rating must be between 1 and 5")
        
        # Check if user already has a review
        existing_review = db_manager.execute_one(
            "SELECT id FROM reviews WHERE user_id = ?",
            (current_user["id"],)
        )
        
        if existing_review:
            # Update existing review
            review_id = existing_review["id"]
            db_manager.execute_write(
                """UPDATE reviews 
                   SET rating = ?, comment = ?, updated_at = CURRENT_TIMESTAMP
                   WHERE id = ?""",
                (rating, comment, review_id)
            )
            logger.info(f"Review updated by user: {current_user['email']}")
            return {"message": "Review updated successfully", "review_id": review_id}
        else:
            # Create new review
            review_id = str(uuid.uuid4())
            db_manager.execute_write(
                """INSERT INTO reviews (id, user_id, user_email, user_name, rating, comment, is_approved)
                   VALUES (?, ?, ?, ?, ?, ?, 1)""",
                (
                    review_id,
                    current_user["id"],
                    current_user["email"],
                    f"{current_user['first_name']} {current_user['last_name']}",
                    rating,
                    comment
                )
            )
            logger.info(f"New review created by user: {current_user['email']}")
            return {"message": "Review created successfully", "review_id": review_id}
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Create review error: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to create review")

