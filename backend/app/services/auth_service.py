from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, ConflictError, ResourceNotFoundError
from app.core.security import (
    create_access_token,
    create_password_reset_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.base import utc_now
from app.models.user import User
from app.repositories.user_repo import RoleRepository, UserRepository
from app.schemas.auth import (
    ForgotPasswordResponse,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TokenResponse,
)
from app.schemas.user import UserOut
from app.services.audit_service import audit_service


class AuthService:
    def __init__(self) -> None:
        self._user_repo = UserRepository()
        self._role_repo = RoleRepository()

    def _issue_token_pair(self, user: User) -> TokenResponse:
        settings = get_settings()
        access_token = create_access_token(
            user_id=user.id,
            username=user.username,
            role=user.role.name,
        )
        refresh_token = create_refresh_token(user_id=user.id)
        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            user=UserOut.model_validate(user),
        )

    def register(
        self,
        db: Session,
        payload: RegisterRequest,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> TokenResponse:
        if self._user_repo.get_by_email(db, payload.email):
            raise ConflictError("An account with this email already exists")
        if self._user_repo.get_by_username(db, payload.username):
            raise ConflictError("This username is already taken")

        viewer_role = self._role_repo.get_by_name(db, "Viewer")
        if viewer_role is None:
            raise ResourceNotFoundError("Role", "Viewer")

        user = User(
            email=payload.email.lower(),
            username=payload.username,
            full_name=payload.full_name,
            hashed_password=hash_password(payload.password),
            role_id=viewer_role.id,
            is_active=True,
            is_verified=True,
        )
        self._user_repo.create(db, user)
        user = self._user_repo.get_by_id(db, user.id)
        assert user is not None

        audit_service.record(
            db,
            action="auth.register",
            resource_type="user",
            resource_id=str(user.id),
            actor=user,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": viewer_role.name},
        )
        db.commit()
        return self._issue_token_pair(user)

    def login(
        self,
        db: Session,
        payload: LoginRequest,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> TokenResponse:
        user = self._user_repo.get_by_identifier(db, payload.username_or_email)
        if user is None or not verify_password(payload.password, user.hashed_password):
            audit_service.record(
                db,
                action="auth.login",
                resource_type="user",
                actor_username=payload.username_or_email,
                status="failure",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "invalid_credentials"},
            )
            db.commit()
            raise AuthenticationError("Invalid username/email or password")

        if not user.is_active:
            audit_service.record(
                db,
                action="auth.login",
                resource_type="user",
                resource_id=str(user.id),
                actor=user,
                status="failure",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "account_inactive"},
            )
            db.commit()
            raise AuthenticationError("User account is deactivated")

        user.last_login_at = utc_now()
        audit_service.record(
            db,
            action="auth.login",
            resource_type="user",
            resource_id=str(user.id),
            actor=user,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.commit()
        db.refresh(user)
        return self._issue_token_pair(user)

    def refresh(self, db: Session, refresh_token: str) -> TokenResponse:
        payload = decode_token(refresh_token, expected_type="refresh")
        user_id = int(payload["sub"])
        user = self._user_repo.get_by_id(db, user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("User account is unavailable or deactivated")
        return self._issue_token_pair(user)

    def forgot_password(
        self,
        db: Session,
        email: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ForgotPasswordResponse:
        settings = get_settings()
        user = self._user_repo.get_by_email(db, email)
        preview_token: Optional[str] = None

        if user is not None and user.is_active:
            reset_token = create_password_reset_token(user.id, user.email)
            if settings.APP_ENV in ("development", "test"):
                preview_token = reset_token
            audit_service.record(
                db,
                action="auth.forgot_password",
                resource_type="user",
                resource_id=str(user.id),
                actor=user,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            db.commit()

        return ForgotPasswordResponse(
            message="If an active account matches that email, password reset instructions have been issued.",
            reset_token_preview=preview_token,
        )

    def reset_password(
        self,
        db: Session,
        payload: ResetPasswordRequest,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> None:
        decoded = decode_token(payload.token, expected_type="reset")
        user_id = int(decoded["sub"])
        user = self._user_repo.get_by_id(db, user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("Unable to reset password for this account")

        user.hashed_password = hash_password(payload.new_password)
        audit_service.record(
            db,
            action="auth.reset_password",
            resource_type="user",
            resource_id=str(user.id),
            actor=user,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.commit()


auth_service = AuthService()
