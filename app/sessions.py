import hashlib
import secrets

from datetime import datetime, timedelta, timezone
from fastapi import Cookie, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import SESSION_TTL_SECONDS
from app.database import get_db
from app.models import SessionRecord

COOKIE_NAME = "session"

def now() -> datetime:
    return datetime.now(timezone.utc)

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def create_session(db: Session, response: Response, user_id: int,
                   scope: str = "full", ttl_seconds: int | None = None) -> None:
    ttl = ttl_seconds or SESSION_TTL_SECONDS
    token = secrets.token_urlsafe(32)
    db.add(
        SessionRecord(
            session_token_hash=hash_token(token),
            user_id=user_id,
            scope=scope,
            expires_at=now() + timedelta(seconds=ttl),
        )
    )
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=ttl,
        httponly=True,
        secure=True,
        samesite="lax",
    )

def get_session(
    session: str | None = Cookie(default=None, alias=COOKIE_NAME),
    db: Session = Depends(get_db),
) -> SessionRecord:
    if session is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    row = db.scalar(
        select(SessionRecord).where(SessionRecord.session_token_hash == hash_token(session))
    )
    if row is None or row.revoked_at is not None or row.expires_at < now():
        raise HTTPException(status_code=401, detail="Not authenticated")
    if row.scope != "full":
        raise HTTPException(status_code=403, detail="Not allowed")
    return row

def get_session_any_scope(
    session: str | None = Cookie(default=None, alias=COOKIE_NAME),
    db: Session = Depends(get_db),
) -> SessionRecord:
    if session is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    row = db.scalar(
        select(SessionRecord).where(SessionRecord.session_token_hash == hash_token(session))
    )
    if row is None or row.revoked_at is not None or row.expires_at < now():
        raise HTTPException(status_code=401, detail="Not authenticated")
    return row