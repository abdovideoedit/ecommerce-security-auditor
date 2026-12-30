from __future__ import annotations

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.errors import AppError, Forbidden
from app.core.security import decode_token
from app.models.entities import User
from app.models.enums import Role

bearer = HTTPBearer(auto_error=False)


class AuthError(AppError):
    status_code = 401
    code = "unauthenticated"

    def __init__(self, message: str | None = None):
        super().__init__(self.code, message)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    token = credentials.credentials if credentials else request.cookies.get("esa_token")
    if not token:
        raise AuthError("missing bearer token")
    try:
        payload = decode_token(token)
    except Exception as exc:  # noqa: BLE001 - any jwt failure is an auth failure
        raise AuthError("invalid or expired token") from exc
    user = db.get(User, payload.get("sub"))
    if user is None or not user.is_active or user.organization_id != payload.get("org"):
        raise AuthError("user not found or inactive")
    return user


def require_roles(*roles: Role):
    def _dep(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise Forbidden(f"requires role: {', '.join(r.value for r in roles)}")
        return user

    return _dep
