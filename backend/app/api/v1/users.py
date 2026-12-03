from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import extract_client_meta, get_current_user, require_roles
from app.core.database import get_db
from app.core.exceptions import AuthorizationError
from app.models.user import User
from app.schemas.common import PaginatedResponse, SortOrder
from app.schemas.user import RoleOut, UserCreateAdmin, UserOut, UserUpdateAdmin
from app.services.user_service import user_service

router = APIRouter(prefix="/users", tags=["User & Role Management"])


@router.get(
    "/roles",
    response_model=list[RoleOut],
    summary="List available RBAC roles (Admin only)",
)
def list_roles(
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> list[RoleOut]:
    roles = user_service.list_roles(db)
    return [RoleOut.model_validate(role) for role in roles]


@router.get(
    "",
    response_model=PaginatedResponse[UserOut],
    summary="List users with pagination, search, filtering, and sorting (Admin only)",
)
def list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: Optional[str] = Query(default=None, max_length=100),
    role_name: Optional[str] = Query(default=None),
    is_active: Optional[bool] = Query(default=None),
    sort_by: str = Query(default="created_at"),
    sort_order: SortOrder = Query(default="desc"),
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[UserOut]:
    users, total = user_service.list_users(
        db=db,
        page=page,
        page_size=page_size,
        search=search,
        role_name=role_name,
        is_active=is_active,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedResponse.build(
        items=[UserOut.model_validate(u) for u in users],
        page=page,
        page_size=page_size,
        total_items=total,
    )


@router.post(
    "",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user with an assigned role (Admin only)",
)
def create_user(
    payload: UserCreateAdmin,
    request: Request,
    actor: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> UserOut:
    ip_address, user_agent = extract_client_meta(request)
    created = user_service.create_user(
        db=db,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return UserOut.model_validate(created)


@router.get(
    "/{user_id}",
    response_model=UserOut,
    summary="Retrieve user details (Admin or self)",
)
def get_user(
    user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserOut:
    if current_user.role.name != "Admin" and current_user.id != user_id:
        raise AuthorizationError("You can only view your own user profile")
    user = user_service.get_user(db, user_id)
    return UserOut.model_validate(user)


@router.patch(
    "/{user_id}",
    response_model=UserOut,
    summary="Update user name, role, or activation status (Admin only)",
)
def update_user(
    user_id: int,
    payload: UserUpdateAdmin,
    request: Request,
    actor: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
) -> UserOut:
    ip_address, user_agent = extract_client_meta(request)
    updated = user_service.update_user(
        db=db,
        user_id=user_id,
        payload=payload,
        actor=actor,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return UserOut.model_validate(updated)
