from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import log_event
from app.database import get_db
from app.models import User
from app.sessions import COOKIE_NAME, get_session

router = APIRouter()

@router.get("/me")
def me(session=Depends(get_session), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.id == session.user_id))
    return {"username": user.username}

@router.post("/logout")
def logout(response: Response, session=Depends(get_session),
           db: Session = Depends(get_db)):
    session.revoked_at = datetime.now(timezone.utc)
    log_event(db, "logout", True, user_id=session.user_id)
    db.commit()
    response.delete_cookie(COOKIE_NAME, httponly=True, secure=True, samesite="lax")
    return {"status": "logged_out"}