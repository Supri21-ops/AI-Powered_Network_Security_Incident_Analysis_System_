from typing import Optional, Tuple

from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, ResourceNotFoundError
from app.core.security import hash_password
from app.models.user import Role, User
from app.repositories.user_repo import RoleRepository, UserRepository
from app.schemas.user import UserCreateAdmin, UserUpdateAdmin
from app.services.audit_service import audit_service


class UserService:
    def __init__(self) -> None:
        self._user_repo = UserRepository()
        self._role_repo = RoleRepository()

    def list_roles(self, db: Session) -> list[Role]:
        return self._role_repo.list_all(db)

    def list_users(
        self,
        db: Session,
        page: int,
        page_size: int,
        search: Optional[str] = None,
        role_name: Optional[str] = None,
        is_active: Optional[bool] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
    ) -> Tuple[list[User], int]:
        return self._user_repo.list_paginated(
            db=db,
            page=page,
            page_size=page_size,
            search=search,
            role_name=role_name,
            is_active=is_active,
            sort_by=sort_by,
            sort_order=sort_order,
        )

    def get_user(self, db: Session, user_id: int) -> User:
        user = self._user_repo.get_by_id(db, user_id)
        if user is None:
            raise ResourceNotFoundError("User", user_id)
        return user

    def create_user(
        self,
        db: Session,
        payload: UserCreateAdmin,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        if self._user_repo.get_by_email(db, payload.email):
            raise ConflictError("An account with this email already exists")
        if self._user_repo.get_by_username(db, payload.username):
            raise ConflictError("This username is already taken")

        role = self._role_repo.get_by_name(db, payload.role_name)
        if role is None:
            raise ResourceNotFoundError("Role", payload.role_name)

        user = User(
            email=payload.email.lower(),
            username=payload.username,
            full_name=payload.full_name,
            hashed_password=hash_password(payload.password),
            role_id=role.id,
            is_active=payload.is_active,
            is_verified=True,
        )
        self._user_repo.create(db, user)
        created = self._user_repo.get_by_id(db, user.id)
        assert created is not None

        audit_service.record(
            db,
            action="user.create",
            resource_type="user",
            resource_id=str(created.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": created.username, "role": role.name},
        )
        db.commit()
        return created

    def update_user(
        self,
        db: Session,
        user_id: int,
        payload: UserUpdateAdmin,
        actor: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        target = self.get_user(db, user_id)
        changes: dict[str, object] = {}

        if payload.full_name is not None and payload.full_name != target.full_name:
            target.full_name = payload.full_name
            changes["full_name"] = payload.full_name

        if payload.role_name is not None and payload.role_name != target.role.name:
            role = self._role_repo.get_by_name(db, payload.role_name)
            if role is None:
                raise ResourceNotFoundError("Role", payload.role_name)
            target.role_id = role.id
            changes["role"] = role.name

        if payload.is_active is not None and payload.is_active != target.is_active:
            target.is_active = payload.is_active
            changes["is_active"] = payload.is_active

        audit_service.record(
            db,
            action="user.update",
            resource_type="user",
            resource_id=str(target.id),
            actor=actor,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"changes": changes},
        )
        db.commit()
        return self.get_user(db, user_id)


user_service = UserService()
