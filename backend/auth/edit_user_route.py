from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.models import User
from backend.database.db import get_db

def _hash_secret(raw: str) -> str:
    import hashlib
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


router = APIRouter(prefix="/api/rbac", tags=["RBAC User Edit"])


class EditUserRequest(BaseModel):
    original_email: str
    full_name: Optional[str] = None
    email: Optional[str] = None
    password: Optional[str] = None
    security_pin: Optional[str] = None
    role: Optional[str] = None


@router.post("/update-user")
def update_rbac_user(payload: EditUserRequest, db: Session = Depends(get_db)):
    orig = (payload.original_email or "").strip()
    user = db.query(User).filter(User.email == orig).first()
    if not user:
        raise HTTPException(status_code=404, detail="User record not found.")

    # 1. Update Full Name
    if payload.full_name and payload.full_name.strip():
        new_name = payload.full_name.strip()
        for attr in ("full_name", "name", "username"):
            if hasattr(user, attr):
                setattr(user, attr, new_name)
                break

    # 2. Update Email (check duplicates)
    if payload.email and payload.email.strip() and payload.email.strip() != orig:
        new_email = payload.email.strip()
        exists = db.query(User).filter(User.email == new_email).first()
        if exists:
            raise HTTPException(status_code=400, detail="Email already in use by another account.")
        user.email = new_email

    # 3. Update Password (if provided)
    if payload.password and payload.password.strip():
        hashed_pw = _hash_secret(payload.password.strip())
        for attr in ("hashed_password", "password_hash", "password"):
            if hasattr(user, attr):
                setattr(user, attr, hashed_pw)
                break

    # 4. Update 4-Digit Security PIN (if provided)
    if payload.security_pin and payload.security_pin.strip():
        pin_val = payload.security_pin.strip()
        if not (pin_val.isdigit() and len(pin_val) == 4):
            raise HTTPException(status_code=400, detail="Security PIN must be exactly 4 digits.")
        for attr in ("security_pin", "pin", "pin_hash", "hashed_pin"):
            if hasattr(user, attr):
                val_to_store = _hash_secret(pin_val) if "hash" in attr else pin_val
                setattr(user, attr, val_to_store)
                break

    # 5. Update Role (protect super_admin from accidental lock-out)
    if payload.role and payload.role.strip():
        current_role = getattr(user, "role", "")
        if current_role != "super_admin":
            user.role = payload.role.strip().lower()

    db.commit()
    db.refresh(user)

    updated_name = getattr(user, "full_name", None) or getattr(user, "name", "")
    return {
        "status": "updated",
        "message": f"Updated details for {updated_name} ({user.email})",
        "user": {
            "name": updated_name,
            "email": user.email,
            "role": getattr(user, "role", "admin"),
        },
    }
