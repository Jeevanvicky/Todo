import os
import secrets
import json
import logging
import traceback
from datetime import datetime

from fastapi import FastAPI, APIRouter, HTTPException, Depends, Security, status, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from bson.objectid import ObjectId
from bson.errors import InvalidId
from pymongo.errors import ConnectionFailure, DuplicateKeyError, WriteError
from pymongo import ReturnDocument

from configration import collection
try:
    from configration import sessions_collection as sessions_coll
except Exception:
    sessions_coll = collection

from database.schema import UserSignup, UserSignin, all_task, serialize_response
from database.models import Todo
from security import (
    hash_pass,
    verify_password,
    create_access_token,
    decode_access_token,
    create_refresh_token_pair,
    hash_refresh_token,
)

app = FastAPI()
router = APIRouter()
bearer_scheme = HTTPBearer()

HEADER_NEW_ACCESS = "X-New-Access-Token"

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:3000",
        "https://your-frontend.com",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[HEADER_NEW_ACCESS],
)

def now_ts():
    return int(datetime.utcnow().timestamp())


async def get_current_user(credentials: HTTPAuthorizationCredentials = Security(bearer_scheme), request: Request = None):
    if request is not None and hasattr(request.state, "refreshed_access"):
        token = request.state.refreshed_access
    else:
        if not credentials or credentials.scheme.lower() != "bearer":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization header missing")
        token = credentials.credentials
    try:
        payload = decode_access_token(token)
    except ValueError as e:
        msg = "Invalid token"
        if str(e) == "Token has expired" or ("expired" in str(e).lower()):
            msg = "Token expired"
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=msg)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")
    try:
        uid = ObjectId(user_id)
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user id in token")
    user = collection.find_one({"_id": uid, "is_deleted": False})
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


@router.post("/signup", status_code=201)
async def create_user(payload: UserSignup):
    try:
        data = payload.dict()
        email = data["email"].lower().strip()
        existing_user = collection.find_one({"email": email})
        if existing_user:
            raise HTTPException(status_code=409, detail="Email already registered")
        hashed = hash_pass(data["password"])
        user_doc = {
            "email": email,
            "password_hash": hashed,
            "name": data.get("name", ""),
            "creation": now_ts(),
            "updated": now_ts(),
            "is_active": True,
            "is_verified": False,
            "last_login": 0,
            "failed_login_attempts": 0,
            "roles": ["user"],
            "is_deleted": False
        }
        result = collection.insert_one(user_doc)
        user_doc["_id"] = result.inserted_id
        return serialize_response(user_doc)
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Email already registered")
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Unhandled error in /signup")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@router.post("/signin", status_code=200)
async def login_user(payload: UserSignin, request: Request):
    try:
        data = payload.dict()
        email = data["email"].lower().strip()
        user = collection.find_one({"email": email})
        if not user:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if not verify_password(data["password"], user.get("password_hash", "")):
            collection.update_one(
                {"_id": user["_id"]},
                {"$inc": {"failed_login_attempts": 1}, "$set": {"updated": now_ts()}}
            )
            raise HTTPException(status_code=401, detail="Invalid credentials")
        collection.update_one(
            {"_id": user["_id"]},
            {"$set": {"last_login": now_ts(), "failed_login_attempts": 0, "updated": now_ts()}}
        )
        access_token = create_access_token(subject=str(user["_id"]))
        raw_refresh, refresh_hash, expiry_ts = create_refresh_token_pair()
        session_id = secrets.token_urlsafe(16)
        session_doc = {
            "session_id": session_id,
            "user_id": str(user["_id"]),
            "refresh_hash": refresh_hash,
            "previous_refresh_hash": None,
            "family_id": None,
            "revoked": False,
            "expires_at": datetime.utcfromtimestamp(expiry_ts),
            "created_at": datetime.utcnow(),
            "last_rotated_at": None,
            "device_info": "web"
        }
        sessions_coll.insert_one(session_doc)
        resp_body = {"access_token": access_token, "token_type": "bearer", "session_id": session_id, "user": serialize_response(user)}
        resp = JSONResponse(resp_body)
        secure_flag = request.url.scheme == "https"
        resp.set_cookie(
            key="refresh",
            value=raw_refresh,
            httponly=True,
            secure=secure_flag,
            samesite="Lax",
            path="/",
            max_age=int(expiry_ts - int(datetime.utcnow().timestamp()))
        )
        try:
            resp.headers[HEADER_NEW_ACCESS] = access_token
        except Exception:
            pass
        return resp
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Unhandled error in /signin")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@router.get("/todos", status_code=200)
async def get_all_todos(current_user: dict = Depends(get_current_user)):
    try:
        owner_id = str(current_user["_id"])
        data = collection.find({
            "is_deleted": False,
            "owner_id": owner_id,
            "title": {"$exists": True}
        })
        return all_task(data, current_user_id=owner_id)
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except Exception as e:
        logging.exception("Unhandled error in GET /todos")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@router.post("/todos", status_code=201)
async def create_task(new_task: Todo, current_user: dict = Depends(get_current_user)):
    try:
        task = new_task.dict()
        task["creation"] = now_ts()
        task["updated"] = now_ts()
        task["is_deleted"] = False
        task["owner_id"] = str(current_user["_id"])
        resp = collection.insert_one(task)
        return JSONResponse(content={"id": str(resp.inserted_id)}, status_code=201)
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Todo already exists")
    except WriteError as e:
        raise HTTPException(status_code=422, detail=f"Invalid document: {e}")
    except Exception as e:
        logging.exception("Unhandled error in POST /todos")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@router.put("/todos/{task_id}", status_code=200)
async def update_task(task_id: str, updated_task: Todo, current_user: dict = Depends(get_current_user)):
    try:
        id = ObjectId(task_id)
        owner_id = str(current_user["_id"])
        existing_doc = collection.find_one({"_id": id, "is_deleted": False, "owner_id": owner_id})
        if not existing_doc:
            raise HTTPException(status_code=404, detail="Task does not exist or you don't have permission")
        task_dict = updated_task.dict()
        task_dict["updated"] = now_ts()
        resp = collection.update_one({"_id": id, "owner_id": owner_id}, {"$set": task_dict})
        return JSONResponse(content={"message": "Task updated successfully", "modified": resp.modified_count > 0}, status_code=200)
    except InvalidId:
        raise HTTPException(status_code=400, detail=f"Invalid task ID format: {task_id}")
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except WriteError as e:
        raise HTTPException(status_code=422, detail=f"Invalid update data: {e}")
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Unhandled error in PUT /todos/{task_id}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@router.delete("/todos/{task_id}", status_code=200)
async def delete_task(task_id: str, current_user: dict = Depends(get_current_user)):
    try:
        id = ObjectId(task_id.strip())
        owner_id = str(current_user["_id"])
        existing_doc = collection.find_one({"_id": id, "is_deleted": False, "owner_id": owner_id})
        if not existing_doc:
            raise HTTPException(status_code=404, detail="Task does not exist or you don't have permission")
        resp = collection.update_one(
            {"_id": id, "owner_id": owner_id},
            {"$set": {"is_deleted": True, "updated": now_ts()}}
        )
        if resp.modified_count == 0:
            raise HTTPException(status_code=500, detail="Failed to delete task")
        return JSONResponse(content={"message": "Task deleted successfully"}, status_code=200)
    except InvalidId:
        raise HTTPException(status_code=400, detail=f"Invalid task ID format: {task_id}")
    except ConnectionFailure:
        raise HTTPException(status_code=503, detail="Database service unavailable")
    except WriteError as e:
        raise HTTPException(status_code=500, detail=f"Database error during deletion: {e}")
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Unhandled error in DELETE /todos/{task_id}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")


@app.middleware("http")
async def refresh_on_expired(request: Request, call_next):
    try:
        auth = request.headers.get("authorization")
        if auth and auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1]
            try:
                decode_access_token(token)
            except ValueError as e:
                if "expired" in str(e).lower():
                    raw_refresh = request.cookies.get("refresh")
                    if raw_refresh:
                        presented_hash = hash_refresh_token(raw_refresh)
                        now = datetime.utcnow()
                        filter_q = {
                            "refresh_hash": presented_hash,
                            "revoked": False,
                            "expires_at": {"$gt": now}
                        }
                        new_raw, new_hash, new_expiry_ts = create_refresh_token_pair()
                        update_doc = {
                            "$set": {
                                "refresh_hash": new_hash,
                                "previous_refresh_hash": presented_hash,
                                "last_rotated_at": now,
                                "expires_at": datetime.utcfromtimestamp(new_expiry_ts)
                            }
                        }
                        updated = sessions_coll.find_one_and_update(
                            filter_q,
                            update_doc,
                            return_document=ReturnDocument.AFTER
                        )
                        if updated:
                            user_id = updated.get("user_id")
                            if user_id:
                                new_access = create_access_token(subject=str(user_id))
                                request.state.refreshed_access = new_access
                                request.state._new_refresh_raw = new_raw
                                request.state._new_refresh_expiry = new_expiry_ts
                                request.state._new_access = new_access
        response = await call_next(request)
        if hasattr(request.state, "_new_refresh_raw"):
            secure_flag = request.url.scheme == "https"
            response.set_cookie(
                key="refresh",
                value=request.state._new_refresh_raw,
                httponly=True,
                secure=secure_flag,
                samesite="Lax",
                path="/",
                max_age=int(request.state._new_refresh_expiry - int(datetime.utcnow().timestamp()))
            )
            try:
                response.headers[HEADER_NEW_ACCESS] = request.state._new_access
            except Exception:
                pass
        return response
    except Exception:
        logging.exception("Unhandled error in refresh_on_expired middleware")
        return await call_next(request)


app.include_router(router)
