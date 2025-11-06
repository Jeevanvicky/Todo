from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional
from bson import ObjectId  

def now_ts() -> int:
    return int(datetime.utcnow().timestamp())

class UserCredentials(BaseModel):
    _id: Optional[str] = None
    email: str
    password_hash: str
    name: Optional[str] = None
    updated: int = Field(default_factory=now_ts)
    creation: int = Field(default_factory=now_ts)
    is_active: bool = True
    is_verified: bool = False
    last_login: int = Field(default_factory=now_ts)
    failed_login_attempts: int = 0

class Todo(BaseModel):
    _id: Optional[str] = None
    title: str
    description: Optional[str] = None
    is_completed: bool = False
    is_deleted: bool = False
    owner_id: Optional[str] = None
    updated: int = Field(default_factory=now_ts)
    creation: int = Field(default_factory=now_ts)

class Session(BaseModel):
    user_id: str
    refresh_hash: str
    previous_refresh_hash: Optional[str] = None
    family_id: Optional[str] = None
    revoked: bool = False
    expires_at: datetime
    created_at: datetime = Field(default_factory=lambda: datetime.utcnow())
    last_rotated_at: Optional[datetime] = None
    device_info: Optional[str] = None
