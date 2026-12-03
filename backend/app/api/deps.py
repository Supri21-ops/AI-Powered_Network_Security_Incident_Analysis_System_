from typing import Callable, Optional, Tuple

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.rate_limit import enforce_rate_limit
from app.core.security import decode_token
from app.models.user import User
from app.repositories.user_repo import UserRepository

bearer_scheme = HTTPBearer(auto_error=False)
_user_repo = UserRepository()


def rate_limit_dependency(scope: str = "global") -> Callable[[Request], None]:
    """Return a FastAPI dependency enforcing rate limits for a given scope."""

    def _check(request: Request) -> None:
        enforce_rate_limit(request, scope=scope)

    return _check


def extract_client_meta(request: Request) -> Tuple[Optional[str], Optional[str]]:
    """Extract client IP address and User-Agent header for audit logging."""
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    return ip_address, user_agent


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate the current user from a Bearer JWT access token."""
    if credentials is None or not credentials.credentials:
        raise AuthenticationError("Authentication credentials were not provided")

    payload = decode_token(credentials.credentials, expected_type="access")
    user_id = int(payload["sub"])
    user = _user_repo.get_by_id(db, user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is invalid or deactivated")
    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Dependency enforcing Role-Based Access Control (RBAC)."""

    def _verify(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.name not in allowed_roles:
            raise AuthorizationError(
                f"Role '{current_user.role.name}' does not have permission for this resource"
            )
        return current_user

    return _verify
