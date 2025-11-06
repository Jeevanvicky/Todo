import os
import time
import bcrypt
import jwt
import secrets
import hmac
import hashlib
from typing import Optional, Tuple, Dict, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials


def hash_pass(plain_password: str) -> str:
    plain_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(plain_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    plain_bytes = plain_password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")
    return bcrypt.checkpw(plain_bytes, hashed_bytes)



JWT_SECRET = os.getenv("JWT_SECRET", "super_secret_key_change_this")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_SECONDS = int(os.getenv("JWT_EXPIRY", "900"))

def create_access_token(subject: str, expires_in: Optional[int] = None) -> str:
   
    now_ts = int(time.time())
    exp = now_ts + (expires_in or ACCESS_TOKEN_EXPIRE_SECONDS)
    payload = {"sub": str(subject), "exp": exp, "iat": now_ts}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def decode_access_token(token: str) -> Dict[str, Any]:
   
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError as e:
        raise ValueError("Token has expired") from e
    except jwt.InvalidTokenError as e:
        raise ValueError("Invalid token") from e

security = HTTPBearer()

def get_current_user_id(creds: HTTPAuthorizationCredentials = Depends(security)) -> str:
    """FastAPI dependency to get current user's id (the JWT 'sub')."""
    token = creds.credentials
    try:
        payload = decode_access_token(token)
        sub = payload.get("sub")
        if not sub:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")
        return str(sub)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication credentials")


REFRESH_TOKEN_EXPIRE_SECONDS = int(os.getenv("REFRESH_TOKEN_EXPIRY", str(7 * 24 * 3600)))

def gen_refresh_token(nbytes: int = 48) -> str:
    return secrets.token_urlsafe(nbytes)


def _hmac_sha256(data: str, key: str) -> str:
    return hmac.new(key.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_refresh_token(token: str) -> str:
    return _hmac_sha256(token, JWT_SECRET)


def verify_refresh_hash(raw_token: str, stored_hash: str) -> bool:
    computed = hash_refresh_token(raw_token)
    return hmac.compare_digest(computed, stored_hash)


def create_refresh_token_pair(expires_in: Optional[int] = None) -> Tuple[str, str, int]:
    raw = gen_refresh_token()
    hashed = hash_refresh_token(raw)
    expiry = int(time.time()) + (expires_in or REFRESH_TOKEN_EXPIRE_SECONDS)
    return raw, hashed, expiry


def rotate_refresh_token() -> Tuple[str, str, int]:
    return create_refresh_token_pair()
