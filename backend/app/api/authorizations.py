"""Authorization evidence, allowlist management, revocation."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user, require_roles
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import AppError, Conflict
from app.models.entities import Authorization, AuthorizedDomain, User
from app.models.enums import AuthorizationStatus, Role
from app.schemas.authorizations import AuthorizationCreate, AuthorizationOut, DomainIn, DomainOut, RevokeRequest
from app.security.audit import record_audit
from app.services.authorizations import effective_status, load_authorization
from app.services.projects import get_project

router = APIRouter(prefix="/projects/{project_id}/authorizations", tags=["authorizations"])

MAX_EVIDENCE_BYTES = 5 * 1024 * 1024
ALLOWED_EVIDENCE_SUFFIXES = {".pdf", ".txt", ".md", ".png", ".jpg", ".jpeg", ".eml"}


class InvalidEvidence(AppError):
    status_code = 422
    code = "invalid_api_input"

    def __init__(self, message: str | None = None):
        super().__init__(self.code, message)


def _to_out(authorization: Authorization) -> AuthorizationOut:
    data = AuthorizationOut.model_validate(authorization).model_dump()
    data["status"] = effective_status(authorization)
    data["domains"] = [DomainOut.model_validate(d).model_dump() for d in authorization.domains]
    return AuthorizationOut(**data)


@router.get("", response_model=list[AuthorizationOut])
def index(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_project(db, user.organization_id, project_id)
    rows = db.execute(
        select(Authorization)
        .where(Authorization.project_id == project_id)
        .options(selectinload(Authorization.domains))
        .order_by(Authorization.created_at.desc())
    ).scalars().all()
    return [_to_out(a) for a in rows]


@router.post("", response_model=AuthorizationOut, status_code=201)
def create(
    project_id: str,
    payload: AuthorizationCreate,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    now = datetime.now(timezone.utc)
    expires = payload.expires_at if payload.expires_at.tzinfo else payload.expires_at.replace(tzinfo=timezone.utc)
    if expires <= now:
        raise InvalidEvidence("authorization expiry must be in the future")

    hostnames = [d.hostname for d in payload.domains]
    if len(set(hostnames)) != len(hostnames):
        raise Conflict("duplicate hostname in the same authorization")

    digest_source = "|".join(
        [payload.evidence_type.value, payload.evidence_ref, payload.evidence_text, payload.granted_by, expires.isoformat()]
    ).encode()
    authorization = Authorization(
        project_id=project_id,
        evidence_type=payload.evidence_type,
        evidence_ref=payload.evidence_ref,
        evidence_text=payload.evidence_text,
        evidence_sha256=hashlib.sha256(digest_source).hexdigest(),
        granted_by=payload.granted_by,
        granted_at=now,
        expires_at=expires,
        notes=payload.notes,
        status=AuthorizationStatus.active,
        created_by=user.id,
    )
    db.add(authorization)
    db.flush()
    for domain in payload.domains:
        db.add(
            AuthorizedDomain(
                project_id=project_id,
                authorization_id=authorization.id,
                hostname=domain.hostname,
                include_subdomains=domain.include_subdomains,
                port=domain.port,
            )
        )
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="authorization.create",
        target_type="authorization",
        target_id=authorization.id,
        request=request,
        detail={"project_id": project_id, "hostnames": hostnames, "expires_at": expires.isoformat()},
    )
    db.commit()
    db.refresh(authorization)
    return _to_out(authorization)


@router.post("/{authorization_id}/evidence", response_model=AuthorizationOut)
async def upload_evidence(
    project_id: str,
    authorization_id: str,
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    """Store the signed scope document and bind its hash to the authorization."""
    get_project(db, user.organization_id, project_id)
    authorization = load_authorization(db, project_id, authorization_id)
    if effective_status(authorization) is AuthorizationStatus.revoked:
        raise Conflict("authorization is revoked")

    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_EVIDENCE_SUFFIXES:
        raise InvalidEvidence(f"unsupported evidence file type: {suffix or 'none'}")
    payload = await file.read(MAX_EVIDENCE_BYTES + 1)
    if len(payload) > MAX_EVIDENCE_BYTES:
        raise InvalidEvidence("evidence file exceeds 5 MB")
    if not payload:
        raise InvalidEvidence("evidence file is empty")

    digest = hashlib.sha256(payload).hexdigest()
    target_dir = Path(get_settings().data_dir) / "evidence"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{digest}{suffix}"
    target.write_bytes(payload)

    authorization.evidence_path = str(target)
    authorization.evidence_sha256 = digest
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="authorization.evidence_upload",
        target_type="authorization",
        target_id=authorization.id,
        request=request,
        detail={"sha256": digest, "bytes": len(payload), "filename": file.filename},
    )
    db.commit()
    db.refresh(authorization)
    return _to_out(authorization)


@router.post("/{authorization_id}/domains", response_model=DomainOut, status_code=201)
def add_domain(
    project_id: str,
    authorization_id: str,
    payload: DomainIn,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    authorization = load_authorization(db, project_id, authorization_id)
    if effective_status(authorization) is AuthorizationStatus.revoked:
        raise Conflict("cannot add hostnames to a revoked authorization")
    exists = db.execute(
        select(AuthorizedDomain).where(
            AuthorizedDomain.authorization_id == authorization_id, AuthorizedDomain.hostname == payload.hostname
        )
    ).scalar_one_or_none()
    if exists is not None:
        raise Conflict("hostname already in this authorization")
    domain = AuthorizedDomain(
        project_id=project_id,
        authorization_id=authorization_id,
        hostname=payload.hostname,
        include_subdomains=payload.include_subdomains,
        port=payload.port,
    )
    db.add(domain)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="authorization.domain_add",
        target_type="authorization",
        target_id=authorization_id,
        request=request,
        detail={"hostname": payload.hostname, "include_subdomains": payload.include_subdomains},
    )
    db.commit()
    db.refresh(domain)
    return DomainOut.model_validate(domain)


@router.delete("/{authorization_id}/domains/{domain_id}", status_code=204)
def remove_domain(
    project_id: str,
    authorization_id: str,
    domain_id: str,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    domain = db.get(AuthorizedDomain, domain_id)
    if domain is None or domain.authorization_id != authorization_id:
        from app.core.errors import NotFound

        raise NotFound("domain not found")
    db.delete(domain)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="authorization.domain_remove",
        target_type="authorization",
        target_id=authorization_id,
        request=request,
        detail={"hostname": domain.hostname},
    )
    db.commit()
    return None


@router.post("/{authorization_id}/revoke", response_model=AuthorizationOut)
def revoke(
    project_id: str,
    authorization_id: str,
    payload: RevokeRequest,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    authorization = load_authorization(db, project_id, authorization_id)
    if authorization.status is AuthorizationStatus.revoked:
        raise Conflict("authorization already revoked")
    authorization.status = AuthorizationStatus.revoked
    authorization.revoked_at = datetime.now(timezone.utc)
    authorization.notes = (authorization.notes + "\n" if authorization.notes else "") + f"revoked: {payload.reason}"
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="authorization.revoke",
        target_type="authorization",
        target_id=authorization.id,
        request=request,
        detail={"reason": payload.reason},
    )
    db.commit()
    db.refresh(authorization)
    return _to_out(authorization)
