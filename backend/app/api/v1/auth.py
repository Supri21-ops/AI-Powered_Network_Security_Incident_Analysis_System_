from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import extract_client_meta, get_current_user, rate_limit_dependency
from app.core.database import get_db
from app.models.user import User
from app.schemas.auth import (
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    RefreshTokenRequest,
    RegisterRequest,
    ResetPasswordRequest,
    TokenResponse,
)
from app.schemas.common import MessageResponse
from app.schemas.user import UserOut
from app.services.audit_service import audit_service
from app.services.auth_service import auth_service

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency("auth"))],
    summary="Register a new Viewer account",
)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    ip_address, user_agent = extract_client_meta(request)
    return auth_service.register(db, payload, ip_address=ip_address, user_agent=user_agent)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_dependency("auth"))],
    summary="Authenticate user and issue JWT access and refresh tokens",
)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    ip_address, user_agent = extract_client_meta(request)
    return auth_service.login(db, payload, ip_address=ip_address, user_agent=user_agent)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_dependency("auth"))],
    summary="Refresh access token using a valid refresh token",
)
def refresh_token(
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    return auth_service.refresh(db, payload.refresh_token)


@router.get(
    "/me",
    response_model=UserOut,
    summary="Retrieve the currently authenticated user profile",
)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(current_user)


@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse,
    dependencies=[Depends(rate_limit_dependency("auth"))],
    summary="Request a password reset token",
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> ForgotPasswordResponse:
    ip_address, user_agent = extract_client_meta(request)
    return auth_service.forgot_password(
        db,
        email=payload.email,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    dependencies=[Depends(rate_limit_dependency("auth"))],
    summary="Reset user password with a valid reset token",
)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> MessageResponse:
    ip_address, user_agent = extract_client_meta(request)
    auth_service.reset_password(db, payload, ip_address=ip_address, user_agent=user_agent)
    return MessageResponse(message="Password has been reset successfully.")


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Record user logout in the audit trail",
)
def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    ip_address, user_agent = extract_client_meta(request)
    audit_service.record(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=str(current_user.id),
        actor=current_user,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.commit()
    return MessageResponse(message="Logged out successfully.")
