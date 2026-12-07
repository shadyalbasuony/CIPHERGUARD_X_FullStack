from sqlalchemy import select
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from app.models import AuditEvent
from app.security import audit_mac

GENESIS = "0" * 64

def record_event(
    db: Session,
    event_type: str,
    actor_id: int | None,
    details: str,
    *,
    commit: bool = True,
):
    last = db.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1))
    previous = last.event_hash if last else GENESIS
    created_at = datetime.now(timezone.utc)
    payload = {"event_type": event_type, "actor_id": actor_id, "details": details,
               "created_at": created_at.isoformat(), "previous_hash": previous}
    digest = audit_mac(payload)
    event = AuditEvent(event_type=event_type, actor_id=actor_id, details=details,
                       created_at=created_at, previous_hash=previous, event_hash=digest)
    db.add(event)
    if commit:
        db.commit()
    else:
        db.flush()
    return event

def verify_audit_chain(db: Session):
    events = db.scalars(select(AuditEvent).order_by(AuditEvent.id.asc())).all()
    previous = GENESIS
    # Recompute using stored timestamps to make the chain independently verifiable.
    import json, hmac, hashlib
    from app.config import AUDIT_HMAC_KEY
    for event in events:
        created_at = event.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        payload = {"event_type": event.event_type, "actor_id": event.actor_id,
                   "details": event.details, "created_at": created_at.isoformat(),
                   "previous_hash": previous}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        expected = hmac.new(AUDIT_HMAC_KEY, canonical, hashlib.sha256).hexdigest()
        if event.previous_hash != previous or not hmac.compare_digest(event.event_hash, expected):
            return False, event.id
        previous = event.event_hash
    return True, None
