import json

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    options_to_json,
    verify_authentication_response,
)
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from app.challenges import consume_challenge, issue_challenge
from app.config import ORIGIN, RP_ID
from app.database import get_db
from app.models import Credential, User, AuditLog
from app.sessions import create_session
from app.audit import log_event

router = APIRouter()

class LoginOptionsRequest(BaseModel):
    username: str | None = None

@router.post("/login/options")
def login_options(body: LoginOptionsRequest, db: Session = Depends(get_db)):
    user = None
    allow = []
    if body.username:
        user = db.scalar(select(User).where(User.username == body.username))
        if user is not None:
            rows = db.scalars(
                select(Credential).where(
                    Credential.user_id == user.id,
                    Credential.revoked_at.is_(None),
                )
            ).all()
            allow = [PublicKeyCredentialDescriptor(id=r.credential_id) for r in rows]

    challenge = issue_challenge(
        db, purpose="login", user_id=user.id if user else None
    )
    options = generate_authentication_options(
        rp_id=RP_ID,
        challenge=challenge,
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    db.commit()
    return json.loads(options_to_json(options))

class LoginVerifyRequest(BaseModel):
    id: str
    rawId: str
    type: str
    response: dict

@router.post("/login/verify")
def login_verify(body: LoginVerifyRequest, response: Response, db: Session = Depends(get_db)):
    fail = HTTPException(status_code=401, detail="Login failed")

    def reject(reason: str, user_id: int | None = None):
        log_event(db, "login", False, reason, user_id)
        db.commit()
        raise fail

    try:
        client_data = json.loads(
            base64url_to_bytes(body.response["clientDataJSON"]).decode("utf-8")
        )
        challenge_value = base64url_to_bytes(client_data["challenge"])
    except Exception:
        reject("malformed clientDataJSON")

    challenge = consume_challenge(db, challenge_value, "login")
    if challenge is None:
        reject("challenge unknown, used, expired or wrong purpose")

    credential = db.scalar(
        select(Credential).where(
            Credential.credential_id == base64url_to_bytes(body.rawId)
        )
    )
    if credential is None or credential.revoked_at is not None:
        reject("credential unknown or revoked")

    if challenge.user_id is not None and credential.user_id != challenge.user_id:
        reject("credential belongs to a different user", credential.user_id)

    try:
        verified = verify_authentication_response(
            credential=body.model_dump_json(),
            expected_challenge=challenge_value,
            expected_origin=ORIGIN,
            expected_rp_id=RP_ID,
            credential_public_key=credential.public_key,
            credential_current_sign_count=credential.sign_count,
            require_user_verification=True,
        )
    except Exception as exc:
        reject(f"verification failed: {type(exc).__name__}", credential.user_id)

    credential.sign_count = verified.new_sign_count
    credential.last_used_at = datetime.now(timezone.utc)
    log_event(db, "login", True, user_id=credential.user_id)
    create_session(db, response, credential.user_id)
    db.commit()
    return {"status": "logged_in"}