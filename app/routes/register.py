import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (
    base64url_to_bytes,
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.challenges import consume_challenge, issue_challenge
from app.config import ORIGIN, RP_ID
from app.database import get_db
from app.models import AuditLog, Credential, User
from app.sessions import create_session
from app.audit import log_event

router = APIRouter()

class RegisterOptionsRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)

@router.post("/register/options")
def register_options(body: RegisterOptionsRequest, db: Session = Depends(get_db)):
    exists = db.scalar(select(User).where(User.username == body.username))
    if exists is not None:
        raise HTTPException(status_code=400, detail="Registration failed")

    user_handle = secrets.token_bytes(64)
    challenge = issue_challenge(
        db,
        purpose="register",
        pending_username=body.username,
        pending_user_handle=user_handle,
    )

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name="Passkey App",
        user_id=user_handle,
        user_name=body.username,
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    db.commit()
    return json.loads(options_to_json(options))

class RegisterVerifyRequest(BaseModel):
    id: str
    rawId: str
    type: str
    response: dict

@router.post("/register/verify")
def register_verify(body: RegisterVerifyRequest, response: Response, db: Session = Depends(get_db)):
    fail = HTTPException(status_code=400, detail="Registration failed")

    try:
        client_data = json.loads(
            base64url_to_bytes(body.response["clientDataJSON"]).decode("utf-8")
        )
        challenge_value = base64url_to_bytes(client_data["challenge"])
    except Exception:
        log_event(db, "register", False, "malformed clientDataJSON")
        create_session(db, response, user.id)
        db.commit()
        raise fail

    challenge = consume_challenge(db, challenge_value, "register")
    if challenge is None:
        log_event(db, "register", False, "challenge unknown, used, expired or wrong purpose")
        db.commit()
        raise fail

    try:
        verified = verify_registration_response(
            credential=body.model_dump_json(),
            expected_challenge=challenge_value,
            expected_origin=ORIGIN,
            expected_rp_id=RP_ID,
            require_user_verification=True,
        )
    except Exception as exc:
        log_event(db, "register", False, f"verification failed: {type(exc).__name__}")
        db.commit()
        raise fail

    user = User(
        username=challenge.pending_username,
        user_handle=challenge.pending_user_handle,
    )
    db.add(user)
    db.flush()
    transports = body.response.get("transports") or []
    db.add(
        Credential(
            user_id=user.id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=",".join(transports) if transports else None,
            device_type=verified.credential_device_type.value,
            backed_up=verified.credential_backed_up,
            name="Passkey đầu tiên",
        )
    )
    log_event(db, "register", True, user_id=user.id)
    create_session(db, response, user.id)
    db.commit()
    return {"status": "registered"}