from sqlalchemy.orm import Session

from app.models import AuditLog

def log_event(db: Session, event_type: str, success: bool,
              detail: str | None = None, user_id: int | None = None) -> None:
    db.add(AuditLog(user_id=user_id, event_type=event_type, success=success,
                    detail=detail))