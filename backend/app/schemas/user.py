from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import sanitize_text


class RoleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    permissions: Dict[str, Any] = Field(default_factory=dict)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    username: str
    full_name: str
    is_active: bool
    is_verified: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime
    role: RoleOut


class UserCreateAdmin(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8, max_length=128)
    role_name: str = Field(default="Viewer")
    is_active: bool = True

    @field_validator("username", "full_name", "role_name")
    @classmethod
    def clean_strings(cls, value: str) -> str:
        return sanitize_text(value)


class UserUpdateAdmin(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    role_name: Optional[str] = None
    is_active: Optional[bool] = None

    @field_validator("full_name", "role_name")
    @classmethod
    def clean_optional_strings(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_text(value) if value is not None else None
