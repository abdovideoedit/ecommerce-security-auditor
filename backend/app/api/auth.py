"""Registration and login. The first user of a new organization is its owner."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthError, get_current_user
from app.core.db import get_db
from app.core.ratelimit import SlidingWindowLimiter
from app.core.security import create_access_token, hash_password, verify_password
from app.models.entities import Organization, User
from app.models.enums import Role
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.security.audit import record_audit

router = APIRouter(prefix="/auth", tags=["auth"])

login_limiter = SlidingWindowLimiter(limit=8, window_seconds=300)


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:80] or "org"


@router.post("/register", response_model=UserOut, status_code=201)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> User:
    existing = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if existing is not None:
        from app.core.errors import Conflict

        raise Conflict("email already registered")

    slug = _slugify(payload.organization_name)
    suffix = 1
    while db.execute(select(Organization).where(Organization.slug == slug)).scalar_one_or_none() is not None:
        suffix += 1
        slug = f"{_slugify(payload.organization_name)}-{suffix}"

    org = Organization(name=payload.organization_name, slug=slug)
    db.add(org)
    db.flush()

    user = User(
        organization_id=org.id,
        email=payload.email.lower(),
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=Role.owner,
    )
    db.add(user)
    db.flush()

    record_audit(
        db,
        organization_id=org.id,
        actor=user,
        action="auth.register",
        target_type="organization",
        target_id=org.id,
        request=request,
    )
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    client = request.client.host if request.client else "unknown"
    login_limiter.hit(f"{client}:{payload.email.lower()}")

    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        record_audit(
            db,
            organization_id=user.organization_id if user else "unknown",
            actor=None,
            action="auth.login",
            outcome="failure",
            request=request,
            detail={"email": payload.email.lower()},
        )
        db.commit()
        raise AuthError("invalid credentials")

    login_limiter.reset(f"{client}:{payload.email.lower()}")
    token, expires_at = create_access_token(subject=user.id, organization_id=user.organization_id, role=user.role.value)
    user.last_login_at = datetime.now(timezone.utc)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="auth.login",
        target_type="user",
        target_id=user.id,
        request=request,
    )
    db.commit()
    return TokenResponse(access_token=token, expires_at=expires_at)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user
