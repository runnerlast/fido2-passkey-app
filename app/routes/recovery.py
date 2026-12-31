import hashlib
import secrets

from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select, func, update
from sqlalchemy.orm import Session

from app.audit import log_event
from app.database import get_db
from app.models import RecoveryCode, AuditLog, Credential, SessionRecord, User
from app.sessions import get_session, create_session
from app.limiter import limiter

router = APIRouter()

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_COUNT = 10
CODE_LENGTH = 16
RECOVERY_SESSION_SECONDS = 600
MAX_FAILURES = 10

def normalize(code: str) -> str:
    return code.replace("-", "").replace(" ", "").upper()

def hash_code(code: str) -> str:
    return hashlib.sha256(normalize(code).encode("utf-8")).hexdigest()

def new_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
    return "-".join(raw[i:i + 4] for i in range(0, CODE_LENGTH, 4))

@router.post("/recovery/codes")
def generate_codes(session=Depends(get_session), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    old = db.scalars(
        select(RecoveryCode).where(
            RecoveryCode.user_id == session.user_id,
            RecoveryCode.used_at.is_(None),
        )
    ).all()
    for row in old:
        row.used_at = now  # old set becomes invalid

    codes = [new_code() for _ in range(CODE_COUNT)]
    for code in codes:
        db.add(RecoveryCode(user_id=session.user_id, code_hash=hash_code(code)))
    log_event(db, "generate_recovery_codes", True, user_id=session.user_id)
    db.commit()
    return {"codes": codes}

class RecoveryVerifyRequest(BaseModel):
    username: str
    code: str

@router.post("/recovery/verify")
@limiter.limit("5/minute")
def recovery_verify(request: Request, body: RecoveryVerifyRequest,
                    response: Response, db: Session = Depends(get_db)):
    fail = HTTPException(status_code=401, detail="Recovery failed")

    def reject(reason: str, user_id: int | None = None):
        log_event(db, "recovery", False, reason, user_id)
        db.commit()
        raise fail

    user = db.scalar(select(User).where(User.username == body.username))
    if user is None:
        reject("unknown user")

    now = datetime.now(timezone.utc)
    failures = db.scalar(
        select(func.count()).select_from(AuditLog).where(
            AuditLog.user_id == user.id,
            AuditLog.event_type == "recovery",
            AuditLog.success.is_(False),
            AuditLog.created_at > now - timedelta(minutes=15),
        )
    )
    if failures >= MAX_FAILURES:
        reject("too many failed attempts", user.id)

    code_row = db.scalar(
        select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == hash_code(body.code),
            RecoveryCode.used_at.is_(None),
        )
    )
    if code_row is None:
        reject("code wrong or already used", user.id)

    # One transaction: everything below is committed together or not at all.
    code_row.used_at = now
    db.execute(update(SessionRecord).where(
        SessionRecord.user_id == user.id,
        SessionRecord.revoked_at.is_(None),
    ).values(revoked_at=now))
    db.execute(update(Credential).where(
        Credential.user_id == user.id,
        Credential.revoked_at.is_(None),
    ).values(revoked_at=now))
    create_session(db, response, user.id, scope="recovery",
                   ttl_seconds=RECOVERY_SESSION_SECONDS)
    log_event(db, "recovery", True, user_id=user.id)
    db.commit()
    return {"status": "recovery_session"}