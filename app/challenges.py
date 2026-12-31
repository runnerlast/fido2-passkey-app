import secrets

from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import CHALLENGE_TTL_SECONDS
from app.models import Challenge

def now() -> datetime:
    return datetime.now(timezone.utc)

def issue_challenge(
    db: Session,
    purpose: str,
    user_id: int | None = None,
    pending_username: str | None = None,
    pending_user_handle: bytes | None = None,
) -> bytes:
    value = secrets.token_bytes(32)
    db.add(
        Challenge(
            challenge=value,
            purpose=purpose,
            user_id=user_id,
            pending_username=pending_username,
            pending_user_handle=pending_user_handle,
            expires_at=now() + timedelta(seconds=CHALLENGE_TTL_SECONDS),
        )
    )
    db.flush()
    return value

def consume_challenge(db: Session, value: bytes, purpose: str) -> Challenge | None:
    row = db.scalar(select(Challenge).where(Challenge.challenge == value))
    if row is None or row.purpose != purpose:
        return None
    if row.used_at is not None:
        return None
    # Mark as used first, so a failed verification cannot be retried.
    row.used_at = now()
    db.flush()
    if row.expires_at < row.used_at:
        return None
    return row