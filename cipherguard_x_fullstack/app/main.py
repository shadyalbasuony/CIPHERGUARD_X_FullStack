import os, uuid, base64
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask
from sqlalchemy.orm import Session
from sqlalchemy import inspect, select, func, text, or_
from sqlalchemy.exc import IntegrityError
import jwt
from app.database import Base, engine, get_db
from app.models import User, Evidence, Approval, ApprovalVote, AuditEvent
from app.schemas import RegisterIn, LoginIn, ApprovalIn, RoleUpdateIn, PromoteUserIn
from app.security import (hash_password, verify_password, create_access_token,
    load_or_create_rsa_keys, encrypt_evidence, decrypt_evidence, sign_digest,
    verify_signature, b64, unb64, ALLOWED_ROLES)
from app.dependencies import current_user, require_roles
from app.audit import record_event, verify_audit_chain
from app.config import STORAGE_DIR, JWT_SECRET

Base.metadata.create_all(bind=engine)
with engine.begin() as migration_connection:
    duplicate_approval_vote = migration_connection.execute(
        select(ApprovalVote.approval_id, ApprovalVote.reviewer_id)
        .group_by(ApprovalVote.approval_id, ApprovalVote.reviewer_id)
        .having(func.count(ApprovalVote.id) > 1)
        .limit(1)
    ).first()
    if duplicate_approval_vote:
        raise RuntimeError(
            "Cannot enforce unique approval votes: duplicate votes already exist "
            f"for approval {duplicate_approval_vote.approval_id} and reviewer "
            f"{duplicate_approval_vote.reviewer_id}. Existing data was not changed."
        )
    existing_vote_columns = {
        column["name"]
        for column in inspect(migration_connection).get_columns("approval_votes")
    }
    if "reviewer_role" not in existing_vote_columns:
        migration_connection.exec_driver_sql(
            "ALTER TABLE approval_votes ADD COLUMN reviewer_role VARCHAR(30)"
        )
    vote_unique_index = next(
        index for index in ApprovalVote.__table__.indexes
        if index.name == "uq_approval_vote_per_reviewer"
    )
    vote_unique_index.create(bind=migration_connection, checkfirst=True)
rsa_private, rsa_public = load_or_create_rsa_keys()
app = FastAPI(title="CIPHERGUARD X API", version="1.0.0",
              description="Academic digital evidence security prototype")
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

def _begin_admin_transaction(db: Session, user_id: int, action: str, target: str):
    db.rollback()
    if db.get_bind().dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    else:
        db.begin()

    actor = db.get(User, user_id)
    if actor is None or not actor.active:
        db.rollback()
        raise HTTPException(401, "User is inactive or missing")
    if actor.role != "admin":
        record_event(
            db, "admin_action_rejected", actor.id,
            f"Action={action}; target={target}; result=forbidden",
            commit=False,
        )
        db.commit()
        raise HTTPException(403, "Administrator role required")
    return actor

def _audit_admin_action(db: Session, actor: User, event_type: str, details: str):
    record_event(db, event_type, actor.id, details, commit=False)
    db.commit()

def _admin_approval_count(db: Session, approval_id: int) -> int:
    return db.scalar(
        select(func.count(func.distinct(ApprovalVote.reviewer_id)))
        .join(User, User.id == ApprovalVote.reviewer_id)
        .where(
            ApprovalVote.approval_id == approval_id,
            ApprovalVote.decision == "approved",
            ApprovalVote.reviewer_role == "admin",
            User.role == "admin",
            User.active.is_(True),
        )
    ) or 0

@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "static" / "index.html")

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "CIPHERGUARD X"}

@app.post("/api/auth/register")
def register(data: RegisterIn, db: Session = Depends(get_db)):
    email = data.email.lower()
    password_hash = hash_password(data.password)
    db.rollback()
    if db.get_bind().dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    else:
        db.begin()
    if db.scalar(select(User).where(User.email == email)):
        db.rollback()
        raise HTTPException(409, "Email already registered")
    count = db.scalar(select(func.count(User.id))) or 0
    role = "admin" if count == 0 else "investigator"
    user = User(email=email, password_hash=password_hash, role=role)
    db.add(user)
    db.flush()
    record_event(
        db, "user_registered", user.id,
        f"New account registered; role={role}", commit=False,
    )
    db.commit()
    db.refresh(user)
    token = create_access_token(user.id, user.role)
    return {"access_token": token, "token_type": "bearer", "user": {"id": user.id, "email": user.email, "role": user.role}}

@app.post("/api/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == data.email.lower()))
    if not user or not verify_password(data.password, user.password_hash):
        record_event(db, "login_failed", None, f"Failed login for {data.email.lower()}")
        raise HTTPException(401, "Incorrect email or password")
    if not user.active:
        raise HTTPException(403, "Account disabled")
    record_event(db, "login_success", user.id, "User logged in")
    return {"access_token": create_access_token(user.id, user.role), "token_type": "bearer",
            "user": {"id": user.id, "email": user.email, "role": user.role}}

@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "role": user.role, "active": user.active}

@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return {"evidence_count": db.scalar(select(func.count(Evidence.id))) or 0,
            "audit_count": db.scalar(select(func.count(AuditEvent.id))) or 0,
            "pending_approvals": db.scalar(select(func.count(Approval.id)).where(Approval.status == "pending")) or 0,
            "role": user.role}

@app.post("/api/evidence")
async def upload_evidence(label: str = Form(...), classification: str = Form("Confidential"),
                          file: UploadFile = File(...), db: Session = Depends(get_db),
                          user: User = Depends(require_roles("admin", "investigator"))):
    if classification not in {"Public", "Internal", "Confidential", "Restricted"}:
        raise HTTPException(400, "Invalid classification")
    if not label.strip() or len(label) > 255:
        raise HTTPException(400, "Invalid evidence label")
    content = await file.read()
    if not content:
        raise HTTPException(400, "Empty files are not accepted")
    if len(content) > 25 * 1024 * 1024:
        raise HTTPException(413, "Maximum upload size is 25 MB in this prototype")
    ciphertext, iv, wrapped, digest = encrypt_evidence(content, rsa_public)
    signature = sign_digest(digest, rsa_private)
    evidence_uuid = str(uuid.uuid4())
    target = STORAGE_DIR / f"{evidence_uuid}.enc"
    target.write_bytes(ciphertext)
    row = Evidence(evidence_uuid=evidence_uuid, label=label.strip(),
        original_filename=Path(file.filename or "evidence.bin").name[:255],
        classification=classification, stored_path=str(target), sha256=digest,
        wrapped_key=b64(wrapped), iv_b64=b64(iv), signature_b64=b64(signature),
        created_by=user.id)
    db.add(row); db.commit(); db.refresh(row)
    record_event(db, "evidence_sealed", user.id, f"Evidence {evidence_uuid} sealed using AES-256-GCM; key wrapped with RSA-OAEP")
    return {"id": row.id, "evidence_uuid": row.evidence_uuid, "label": row.label,
            "filename": row.original_filename, "classification": row.classification,
            "sha256": row.sha256, "signature_valid": True, "status": "sealed",
            "created_at": row.created_at.isoformat()}

@app.get("/api/evidence")
def list_evidence(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Evidence).order_by(Evidence.created_at.desc())).all()
    return [{"id": r.id, "evidence_uuid": r.evidence_uuid, "label": r.label,
             "filename": r.original_filename, "classification": r.classification,
             "sha256": r.sha256, "status": "sealed",
             "created_at": r.created_at.isoformat()} for r in rows]

@app.get("/api/evidence/{evidence_id}/download")
def download_evidence(evidence_id: int, db: Session = Depends(get_db),
                      user: User = Depends(require_roles("admin", "investigator"))):
    row = db.get(Evidence, evidence_id)
    if not row:
        raise HTTPException(404, "Evidence not found")
    # Restricted/Confidential evidence requires an approved request from this user unless admin.
    if row.classification in {"Confidential", "Restricted"} and user.role != "admin":
        approved = db.scalar(select(Approval).where(
            Approval.evidence_id == row.id, Approval.requested_by == user.id, Approval.status == "approved"))
        if not approved or _admin_approval_count(db, approved.id) < 2:
            raise HTTPException(
                403,
                "Two distinct administrator approvals are required for this evidence",
            )
    ciphertext = Path(row.stored_path).read_bytes()
    try:
        plaintext = decrypt_evidence(ciphertext, unb64(row.iv_b64), unb64(row.wrapped_key), rsa_private)
    except Exception:
        record_event(db, "evidence_decryption_failed", user.id, f"Evidence {row.evidence_uuid}")
        raise HTTPException(500, "Evidence could not be authenticated or decrypted")
    import hashlib
    digest = hashlib.sha256(plaintext).hexdigest()
    if digest != row.sha256 or not verify_signature(row.sha256, unb64(row.signature_b64), rsa_public):
        record_event(db, "evidence_integrity_failed", user.id, f"Evidence {row.evidence_uuid}")
        raise HTTPException(409, "Integrity or signature verification failed")
    record_event(db, "evidence_downloaded", user.id, f"Evidence {row.evidence_uuid} decrypted and verified")
    temp = STORAGE_DIR / f"download-{uuid.uuid4()}-{row.original_filename}"
    try:
        temp.write_bytes(plaintext)
    except OSError:
        temp.unlink(missing_ok=True)
        raise HTTPException(500, "Recovered evidence could not be prepared for download")
    return FileResponse(temp, filename=row.original_filename, media_type="application/octet-stream",
                        background=BackgroundTask(temp.unlink, missing_ok=True))

@app.post("/api/evidence/{evidence_id}/approvals")
def request_approval(evidence_id: int, data: ApprovalIn, db: Session = Depends(get_db),
                     user: User = Depends(require_roles("admin", "investigator"))):
    row = db.get(Evidence, evidence_id)
    if not row: raise HTTPException(404, "Evidence not found")
    approval = Approval(evidence_id=evidence_id, requested_by=user.id, reason=data.reason, status="pending")
    db.add(approval); db.commit(); db.refresh(approval)
    record_event(db, "approval_requested", user.id, f"Approval {approval.id} requested for evidence {evidence_id}")
    return {"id": approval.id, "status": approval.status}

@app.get("/api/approvals")
def list_approvals(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Approval).order_by(Approval.created_at.desc())).all()
    result=[]
    for a in rows:
        evidence = db.get(Evidence, a.evidence_id)
        requester = db.get(User, a.requested_by)
        votes = db.execute(
            select(ApprovalVote, User)
            .join(User, User.id == ApprovalVote.reviewer_id)
            .where(ApprovalVote.approval_id == a.id)
            .order_by(ApprovalVote.created_at.asc(), ApprovalVote.id.asc())
        ).all()
        result.append({"id":a.id,"evidence_id":a.evidence_id,"reason":a.reason,"status":a.status,
                       "requested_by":a.requested_by,
                       "requester_email":requester.email if requester else None,
                       "evidence_label":evidence.label if evidence else None,
                       "evidence_filename":evidence.original_filename if evidence else None,
                       "classification":evidence.classification if evidence else None,
                       "created_at":a.created_at.isoformat(),
                       "approval_count":_admin_approval_count(db, a.id),
                       "votes":[{"reviewer_id":vote.reviewer_id,"reviewer_email":reviewer.email,
                                 "reviewer_role":vote.reviewer_role,"reviewer_active":reviewer.active,
                                 "counted_as_admin":vote.decision == "approved"
                                 and vote.reviewer_role == "admin"
                                 and reviewer.role == "admin" and reviewer.active,
                                 "decision":vote.decision,"created_at":vote.created_at.isoformat()}
                                for vote, reviewer in votes]})
    return result

@app.post("/api/approvals/{approval_id}/approve")
def approve(approval_id: int, db: Session = Depends(get_db),
            user: User = Depends(current_user)):
    actor = _begin_admin_transaction(
        db, user.id, "approve_request", f"approval_id={approval_id}",
    )
    approval = db.get(Approval, approval_id)
    if not approval:
        db.rollback()
        raise HTTPException(404, "Approval request not found")
    if approval.status != "pending":
        db.rollback()
        raise HTTPException(409, "Request is no longer pending")
    if approval.requested_by == actor.id:
        _audit_admin_action(
            db, actor, "approval_vote_rejected",
            f"Approval {approval.id}: requester cannot approve own request; result=forbidden",
        )
        raise HTTPException(403, "Requester cannot approve their own request")

    vote = ApprovalVote(
        approval_id=approval.id, reviewer_id=actor.id,
        reviewer_role=actor.role, decision="approved",
    )
    db.add(vote)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        record_event(
            db, "approval_vote_rejected", actor.id,
            f"Approval {approval_id}: duplicate admin vote; result=conflict",
        )
        raise HTTPException(409, "You already approved this request")

    approval_count = _admin_approval_count(db, approval.id)
    if approval_count >= 2:
        approval.status = "approved"
    record_event(
        db, "approval_vote", actor.id,
        f"Approval {approval.id}: approved; distinct_admin_approvals="
        f"{approval_count}; status={approval.status}",
        commit=False,
    )
    db.commit()
    return {"status": approval.status, "approval_count": approval_count}

@app.get("/api/audit")
def audit(
    response: Response,
    event_type: str | None = Query(default=None, max_length=100),
    actor_id: int | None = Query(default=None, ge=1),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "auditor")),
):
    filters = []
    if event_type:
        filters.append(AuditEvent.event_type == event_type)
    if actor_id is not None:
        filters.append(AuditEvent.actor_id == actor_id)
    if search:
        filters.append(or_(
            AuditEvent.event_type.contains(search, autoescape=True),
            AuditEvent.details.contains(search, autoescape=True),
        ))
    statement = select(AuditEvent)
    count_statement = select(func.count(AuditEvent.id))
    if filters:
        statement = statement.where(*filters)
        count_statement = count_statement.where(*filters)
    total = db.scalar(count_statement) or 0
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(offset)
    rows = db.execute(
        statement.add_columns(User.email.label("actor_email"))
        .outerjoin(User, AuditEvent.actor_id == User.id)
        .order_by(AuditEvent.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return [{"id":event.id,"event_type":event.event_type,"actor_id":event.actor_id,
             "actor_email":actor_email,"details":event.details,
             "created_at":event.created_at.isoformat(),"event_hash":event.event_hash}
            for event, actor_email in rows]

@app.get("/api/audit/verify")
def audit_verify(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "auditor"))):
    valid, failed_id=verify_audit_chain(db)
    record_event(db,"audit_chain_verified",user.id,f"Audit chain valid={valid}; failed_event={failed_id}")
    return {"valid":valid,"failed_event_id":failed_id}

@app.get("/api/admin/users")
def users(db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    rows = db.scalars(select(User).order_by(User.id)).all()
    return [
        {
            "id": row.id,
            "email": row.email,
            "role": row.role,
            "active": row.active,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]

@app.post("/api/admin/users/promote")
def promote_user(data: PromoteUserIn, db: Session = Depends(get_db),
                 user: User = Depends(current_user)):
    actor = _begin_admin_transaction(
        db, user.id, "promote_user", f"email={data.email.lower()}",
    )
    target = db.scalar(select(User).where(User.email == data.email.lower()))
    if target is None:
        db.rollback()
        raise HTTPException(404, "No registered account exists for this email")
    if not target.active:
        db.rollback()
        raise HTTPException(409, "A deactivated account cannot be promoted")
    if target.role == "admin":
        db.rollback()
        raise HTTPException(409, "This account is already an administrator")
    previous_role = target.role
    target.role = "admin"
    _audit_admin_action(
        db, actor, "user_role_promoted",
        f"Target user_id={target.id}; email={target.email}; "
        f"previous_role={previous_role}; new_role=admin; result=success",
    )
    return {"id": target.id, "email": target.email, "role": target.role}

@app.patch("/api/admin/users/{user_id}/role")
def update_role(user_id:int,data:RoleUpdateIn,db:Session=Depends(get_db),user:User=Depends(current_user)):
    actor = _begin_admin_transaction(
        db, user.id, "change_user_role", f"user_id={user_id}",
    )
    if data.role not in ALLOWED_ROLES:
        db.rollback()
        raise HTTPException(400, "Invalid role")
    target = db.get(User, user_id)
    if not target:
        db.rollback()
        raise HTTPException(404, "User not found")
    if target.role == data.role:
        db.rollback()
        raise HTTPException(409, f"User already has the {data.role} role")
    if target.id == actor.id and data.role != "admin":
        db.rollback()
        raise HTTPException(400, "You cannot remove your own administrator role")
    if target.active and target.role == "admin" and data.role != "admin":
        active_admins = db.scalar(
            select(func.count(User.id)).where(
                User.role == "admin", User.active.is_(True),
            )
        ) or 0
        if active_admins <= 1:
            db.rollback()
            raise HTTPException(409, "The last active administrator cannot be demoted")
    previous_role = target.role
    target.role = data.role
    _audit_admin_action(
        db, actor, "user_role_changed",
        f"Target user_id={target.id}; email={target.email}; "
        f"previous_role={previous_role}; new_role={data.role}; result=success",
    )
    return {"id": target.id, "email": target.email, "role": target.role}

@app.post("/api/admin/users/{user_id}/deactivate")
def deactivate_user(user_id: int, db: Session = Depends(get_db),
                    user: User = Depends(current_user)):
    actor = _begin_admin_transaction(
        db, user.id, "deactivate_user", f"user_id={user_id}",
    )
    target = db.get(User, user_id)
    if not target:
        db.rollback()
        raise HTTPException(404, "User not found")
    if target.id == actor.id:
        db.rollback()
        raise HTTPException(400, "You cannot deactivate your own account")
    if not target.active:
        db.rollback()
        raise HTTPException(409, "Account is already deactivated")
    if target.role == "admin":
        active_admins = db.scalar(
            select(func.count(User.id)).where(
                User.role == "admin", User.active.is_(True),
            )
        ) or 0
        if active_admins <= 1:
            db.rollback()
            raise HTTPException(409, "The last active administrator cannot be deactivated")
    target.active = False
    _audit_admin_action(
        db, actor, "user_deactivated",
        f"Target user_id={target.id}; email={target.email}; result=success",
    )
    return {"id": target.id, "email": target.email, "active": target.active}

@app.post("/api/admin/users/{user_id}/activate")
def activate_user(user_id: int, db: Session = Depends(get_db),
                  user: User = Depends(current_user)):
    actor = _begin_admin_transaction(
        db, user.id, "activate_user", f"user_id={user_id}",
    )
    target = db.get(User, user_id)
    if not target:
        db.rollback()
        raise HTTPException(404, "User not found")
    if target.active:
        db.rollback()
        raise HTTPException(409, "Account is already active")
    target.active = True
    _audit_admin_action(
        db, actor, "user_activated",
        f"Target user_id={target.id}; email={target.email}; result=success",
    )
    return {"id": target.id, "email": target.email, "active": target.active}

@app.get("/api/crypto/public-key")
def public_key():
    pem=rsa_public.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.PEM,
        __import__("cryptography").hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"algorithm":"RSA-OAEP-3072-SHA256","public_key_pem":pem.decode()}
