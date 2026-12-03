from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import hash_password
from app.models.user import Role, User
from app.repositories.user_repo import RoleRepository, UserRepository

logger = get_logger("app.seed")

DEFAULT_ROLES = [
    {
        "name": "Admin",
        "description": "Full platform administration, user/role management, audit logs, and incident operations.",
        "permissions": {
            "users:read": True,
            "users:write": True,
            "audit:read": True,
            "traffic:ingest": True,
            "incidents:write": True,
            "analysis:generate": True,
            "system:configure": True,
        },
    },
    {
        "name": "Security Analyst",
        "description": "Monitor traffic, inspect threats, investigate incidents, and generate AI analyses.",
        "permissions": {
            "users:read": False,
            "users:write": False,
            "audit:read": False,
            "traffic:ingest": True,
            "incidents:write": True,
            "analysis:generate": True,
            "system:configure": False,
        },
    },
    {
        "name": "Viewer",
        "description": "Read-only access to security dashboards, incidents, and analytics reports.",
        "permissions": {
            "users:read": False,
            "users:write": False,
            "audit:read": False,
            "traffic:ingest": False,
            "incidents:write": False,
            "analysis:generate": False,
            "system:configure": False,
        },
    },
]


def seed_initial_data(db: Session) -> None:
    """Idempotently seed RBAC roles and the default Admin account."""
    role_repo = RoleRepository()
    user_repo = UserRepository()
    settings = get_settings()

    roles_by_name: dict[str, Role] = {}
    for role_def in DEFAULT_ROLES:
        existing = role_repo.get_by_name(db, role_def["name"])
        if existing is None:
            existing = role_repo.create(
                db,
                Role(
                    name=role_def["name"],
                    description=role_def["description"],
                    permissions=role_def["permissions"],
                ),
            )
            logger.info("Seeded role: %s", role_def["name"])
        roles_by_name[role_def["name"]] = existing

    admin_user = user_repo.get_by_email(db, settings.INITIAL_ADMIN_EMAIL)
    if admin_user is None and user_repo.get_by_username(db, settings.INITIAL_ADMIN_USERNAME) is None:
        admin_role = roles_by_name["Admin"]
        user_repo.create(
            db,
            User(
                email=settings.INITIAL_ADMIN_EMAIL.lower(),
                username=settings.INITIAL_ADMIN_USERNAME,
                full_name="System Administrator",
                hashed_password=hash_password(settings.INITIAL_ADMIN_PASSWORD),
                role_id=admin_role.id,
                is_active=True,
                is_verified=True,
            ),
        )
        logger.info("Seeded initial admin user: %s", settings.INITIAL_ADMIN_USERNAME)

    db.commit()
