import json

from fastapi import HTTPException, APIRouter, Depends, Response
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
from datetime import datetime, timezone
from webauthn import (
    base64url_to_bytes,
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.audit import log_event
from app.challenges import consume_challenge, issue_challenge
from app.config import ORIGIN, RP_ID
from app.database import get_db
from app.models import Credential, User, RecoveryCode
from app.sessions import get_session_any_scope, get_session, create_session

router = APIRouter()

@router.get("/passkeys")
def list_passkeys(session=Depends(get_session), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(Credential)
        .where(Credential.user_id == session.user_id, Credential.revoked_at.is_(None))
        .order_by(Credential.created_at)
    ).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "created_at": r.created_at,
            "last_used_at": r.last_used_at,
            "type": "đồng bộ" if r.backed_up else "gắn thiết bị",
        }
        for r in rows
    ]

class AddOptionsRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)

class AddVerifyRequest(BaseModel):
    id: str
    rawId: str
    type: str
    response: dict

@router.post("/passkeys/options")
def add_options(body: AddOptionsRequest, session=Depends(get_session_any_scope),
                db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.id == session.user_id))
    existing = db.scalars(
        select(Credential).where(Credential.user_id == user.id,
                                 Credential.revoked_at.is_(None))
    ).all()
    challenge = issue_challenge(
        db, purpose="add_passkey", user_id=user.id, pending_username=body.name
    )
    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name="Passkey App",
        user_id=user.user_handle,
        user_name=user.username,
        challenge=challenge,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=c.credential_id) for c in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    db.commit()
    return json.loads(options_to_json(options))

@router.post("/passkeys/verify")
def add_verify(body: AddVerifyRequest, response: Response,
               session=Depends(get_session_any_scope),
               db: Session = Depends(get_db)):
    fail = HTTPException(status_code=400, detail="Request failed")

    def reject(reason: str):
        log_event(db, "add_passkey", False, reason, session.user_id)
        db.commit()
        raise fail

    try:
        client_data = json.loads(
            base64url_to_bytes(body.response["clientDataJSON"]).decode("utf-8")
        )
        challenge_value = base64url_to_bytes(client_data["challenge"])
    except Exception:
        reject("malformed clientDataJSON")

    challenge = consume_challenge(db, challenge_value, "add_passkey")
    if challenge is None:
        reject("challenge unknown, used, expired or wrong purpose")
    if challenge.user_id != session.user_id:
        reject("challenge issued for a different user")

    try:
        verified = verify_registration_response(
            credential=body.model_dump_json(),
            expected_challenge=challenge_value,
            expected_origin=ORIGIN,
            expected_rp_id=RP_ID,
            require_user_verification=True,
        )
    except Exception as exc:
        reject(f"verification failed: {type(exc).__name__}")

    transports = body.response.get("transports") or []
    db.add(
        Credential(
            user_id=session.user_id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=",".join(transports) if transports else None,
            device_type=verified.credential_device_type.value,
            backed_up=verified.credential_backed_up,
            name=challenge.pending_username,
        )
    )
    log_event(db, "add_passkey", True, user_id=session.user_id)
    if session.scope != "full":
        session.revoked_at = datetime.now(timezone.utc)
        create_session(db, response, session.user_id)
    db.commit()
    return {"status": "added"}

class RenameRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)

def get_own_passkey(db: Session, passkey_id: int, user_id: int) -> Credential:
    row = db.scalar(
        select(Credential).where(
            Credential.id == passkey_id,
            Credential.user_id == user_id,
            Credential.revoked_at.is_(None),
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    return row

@router.patch("/passkeys/{passkey_id}")
def rename_passkey(passkey_id: int, body: RenameRequest,
                   session=Depends(get_session), db: Session = Depends(get_db)):
    row = get_own_passkey(db, passkey_id, session.user_id)
    row.name = body.name
    log_event(db, "rename_passkey", True, user_id=session.user_id)
    db.commit()
    return {"status": "renamed"}

@router.delete("/passkeys/{passkey_id}")
def revoke_passkey(passkey_id: int, session=Depends(get_session),
                   db: Session = Depends(get_db)):
    row = get_own_passkey(db, passkey_id, session.user_id)
    active = db.scalar(
        select(func.count()).select_from(Credential).where(
            Credential.user_id == session.user_id,
            Credential.revoked_at.is_(None),
        )
    )
    if active <= 1:
        valid_codes = db.scalar(
            select(func.count()).select_from(RecoveryCode).where(
                RecoveryCode.user_id == session.user_id,
                RecoveryCode.used_at.is_(None),
            )
        )
        if valid_codes == 0:
            log_event(db, "revoke_passkey", False,
                      "last passkey, no recovery codes", session.user_id)
            db.commit()
            raise HTTPException(status_code=409,
                                detail="Cannot revoke the last passkey")
    row.revoked_at = datetime.now(timezone.utc)
    log_event(db, "revoke_passkey", True, user_id=session.user_id)
    db.commit()
    return {"status": "revoked"}