from pydantic import BaseModel, EmailStr, validator
from typing import Optional
import re

class UserSignup(BaseModel):
    email: EmailStr
    password: str
    name: Optional[str] = None

    @validator("password")
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter")
        if not re.search(r"\d", v):
            raise ValueError("Password must contain at least one number")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character")
        return v

    @validator("name")
    def validate_name(cls, v):
        if v is None:
            return v
        if not re.match(r"^[A-Za-z\s]+$", v):
            raise ValueError("Name must contain only letters and spaces")
        return v


class UserSignin(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    pass


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class RefreshResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    email: str
    name: Optional[str]
    is_active: bool
    is_verified: bool


class SessionResponse(BaseModel):
    user_id: str
    family_id: Optional[str] = None
    revoked: bool
    expires_at: int
    created_at: int
    last_rotated_at: Optional[int] = None
    device_info: Optional[str] = None



def unique(todo):
    """Serialize a single todo document."""
    return {
        "id": str(todo["_id"]),
        "title": str(todo["title"]),
        "description": str(todo.get("description", "")),
        "status": bool(todo.get("is_completed", False)),
        "owner_id": str(todo.get("owner_id", "")),
    }


def all_task(todos, current_user_id: str = None):
    tasks = []
    for todo in todos:
        if current_user_id:
            if todo.get("owner_id") != current_user_id:
                continue
        tasks.append(unique(todo))
    return tasks

 

def serialize_signup(user):
    return {
        "email": str(user["email"]),
        "password": str(user["password"]),
        "name": str(user.get("name", "")),
    }


def serialize_signin(user):
    return {
        "email": str(user["email"]),
        "password": str(user["password"]),
    }


def serialize_response(user):
    return {
        "_id": str(user["_id"]),
        "email": str(user["email"]),
        "name": str(user.get("name", "")),
        "is_active": bool(user.get("is_active", True)),
        "is_verified": bool(user.get("is_verified", False)),
        "creation": int(user.get("creation", 0)),
        "updated": int(user.get("updated", 0)),
        "last_login": int(user.get("last_login", 0)),
        "failed_login_attempts": int(user.get("failed_login_attempts", 0)),
    }


def serialize_session(session_doc):
    return {
        "user_id": str(session_doc.get("user_id")),
        "family_id": session_doc.get("family_id"),
        "revoked": bool(session_doc.get("revoked", False)),
        "expires_at": int(session_doc.get("expires_at").timestamp()) if session_doc.get("expires_at") else 0,
        "created_at": int(session_doc.get("created_at").timestamp()) if session_doc.get("created_at") else 0,
        "last_rotated_at": int(session_doc.get("last_rotated_at").timestamp()) if session_doc.get("last_rotated_at") else None,
        "device_info": session_doc.get("device_info"),
    }
