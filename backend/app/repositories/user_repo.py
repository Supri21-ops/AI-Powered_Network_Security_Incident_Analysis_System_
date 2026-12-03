from typing import Optional, Tuple

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.user import Role, User
from app.repositories.base import apply_sorting, paginate_select


class RoleRepository:
    def get_by_name(self, db: Session, name: str) -> Optional[Role]:
        return db.execute(select(Role).where(Role.name == name)).scalar_one_or_none()

    def list_all(self, db: Session) -> list[Role]:
        return list(db.execute(select(Role).order_by(Role.id.asc())).scalars().all())

    def create(self, db: Session, role: Role) -> Role:
        db.add(role)
        db.flush()
        return role


class UserRepository:
    SORT_FIELDS = {
        "id": User.id,
        "username": User.username,
        "email": User.email,
        "created_at": User.created_at,
        "last_login_at": User.last_login_at,
    }

    def get_by_id(self, db: Session, user_id: int) -> Optional[User]:
        stmt = select(User).options(joinedload(User.role)).where(User.id == user_id)
        return db.execute(stmt).scalar_one_or_none()

    def get_by_email(self, db: Session, email: str) -> Optional[User]:
        stmt = select(User).options(joinedload(User.role)).where(User.email == email.lower())
        return db.execute(stmt).scalar_one_or_none()

    def get_by_username(self, db: Session, username: str) -> Optional[User]:
        stmt = select(User).options(joinedload(User.role)).where(User.username == username)
        return db.execute(stmt).scalar_one_or_none()

    def get_by_identifier(self, db: Session, identifier: str) -> Optional[User]:
        stmt = (
            select(User)
            .options(joinedload(User.role))
            .where(or_(User.email == identifier.lower(), User.username == identifier))
        )
        return db.execute(stmt).scalar_one_or_none()

    def list_paginated(
        self,
        db: Session,
        page: int = 1,
        page_size: int = 20,
        search: Optional[str] = None,
        role_name: Optional[str] = None,
        is_active: Optional[bool] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
    ) -> Tuple[list[User], int]:
        stmt = select(User).options(joinedload(User.role))

        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    User.username.ilike(pattern),
                    User.email.ilike(pattern),
                    User.full_name.ilike(pattern),
                )
            )
        if role_name:
            stmt = stmt.join(User.role).where(Role.name == role_name)
        if is_active is not None:
            stmt = stmt.where(User.is_active == is_active)

        stmt = apply_sorting(stmt, User, sort_by, sort_order, self.SORT_FIELDS, "created_at")
        return paginate_select(db, stmt, page, page_size)

    def create(self, db: Session, user: User) -> User:
        db.add(user)
        db.flush()
        db.refresh(user)
        return user
