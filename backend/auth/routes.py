from fastapi import Request
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, Response, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from backend.database.db import get_db
from backend.database.models import User, OTPCode, AuditLog
from backend.auth.security import (
    hash_secret, verify_secret, create_access_token,
    get_current_user, can_manage_target_role
)
from backend.auth.email_service import generate_6_digit_otp, send_otp_email


def _extract_real_ip(request: Request) -> str:
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"

router = APIRouter(prefix="/api/auth", tags=["Authentication & RBAC"])

# --- Pydantic Schemas ---
class LoginStep1(BaseModel):
    email: EmailStr
    password: str

class LoginStep2(BaseModel):
    email: EmailStr
    otp_code: str

class LoginStep3(BaseModel):
    email: EmailStr
    security_pin: str

class ForgotPasswordReq(BaseModel):
    email: EmailStr

class ResetPasswordReq(BaseModel):
    email: EmailStr
    otp_code: str
    new_password: str

class CreateUserReq(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    security_pin: str
    role: str  # admin, user, member

class UpdateRoleReq(BaseModel):
    new_role: str
    is_active: bool = True

def log_audit(db: Session, email: str, role: str, action: str, details: str = "", ip: str = "127.0.0.1"):
    entry = AuditLog(actor_email=email, actor_role=role, action=action, details=details, ip_address=ip)
    db.add(entry)
    db.commit()

# --- 3-STEP LOGIN FLOW ---

@router.post("/login/step1")
def login_step1(payload: LoginStep1, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email, User.is_active == True).first()
    if not user or not verify_secret(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    # Generate & send 6-digit OTP
    otp = generate_6_digit_otp()
    db.query(OTPCode).filter(OTPCode.email == user.email, OTPCode.purpose == "login", OTPCode.is_used == False).update({"is_used": True})
    otp_entry = OTPCode(
        email=user.email,
        otp_code=otp,
        purpose="login",
        expires_at=datetime.utcnow() + timedelta(minutes=5)
    )
    db.add(otp_entry)
    db.commit()

    send_otp_email(user.email, otp, purpose="login")
    return {"status": "step1_passed", "message": "6-digit OTP sent to your Gmail (check terminal if SMTP not set)."}

@router.post("/login/step2")
def login_step2(payload: LoginStep2, db: Session = Depends(get_db)):
    otp_record = (
        db.query(OTPCode)
        .filter(OTPCode.email == payload.email, OTPCode.purpose == "login", OTPCode.is_used == False)
        .order_by(OTPCode.id.desc())
        .first()
    )
    if not otp_record:
        raise HTTPException(status_code=400, detail="No active OTP found. Please restart login.")
    if datetime.utcnow() > otp_record.expires_at:
        otp_record.is_used = True
        db.commit()
        raise HTTPException(status_code=400, detail="OTP expired. Please request a new one.")
    if otp_record.attempts >= 3:
        otp_record.is_used = True
        db.commit()
        raise HTTPException(status_code=400, detail="Maximum OTP attempts exceeded.")

    if otp_record.otp_code != payload.otp_code:
        otp_record.attempts += 1
        db.commit()
        raise HTTPException(status_code=401, detail=f"Invalid OTP. Attempts left: {3 - otp_record.attempts}")

    otp_record.is_used = True
    db.commit()
    return {"status": "step2_passed", "message": "OTP verified! Proceed to Step 3 (Security PIN)."}

@router.post("/login/step3")
def login_step3(payload: LoginStep3, response: Response, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email, User.is_active == True).first()
    if not user or not verify_secret(payload.security_pin, user.security_pin_hash):
        raise HTTPException(status_code=401, detail="Invalid 4-digit Security PIN")

    token = create_access_token({"sub": user.email, "role": user.role})
    _ip = _extract_real_ip(request)
    user.last_login_ip = _ip
    try:
        from backend.database.models import AuditLog
        db.add(AuditLog(user_email=user.email, user_role=user.role, action='USER_LOGIN', details=f'Logged in from IP: {_ip}'))
    except Exception:
        pass
    db.commit()
    response.set_cookie(key="access_token", value=token, httponly=True, samesite="lax", max_age=7200)

    log_audit(db, user.email, user.role, "LOGIN_SUCCESS", "3-Step Verification Completed", request.client.host)
    return {"status": "authenticated", "role": user.role, "redirect": "/dashboard"}

@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("access_token")
    return {"status": "logged_out"}

# --- FORGOT PASSWORD (GMAIL 6-DIGIT OTP) ---

@router.post("/forgot-password/send-otp")
def forgot_password_send_otp(payload: ForgotPasswordReq, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="No account found with this email")

    otp = generate_6_digit_otp()
    otp_entry = OTPCode(
        email=user.email,
        otp_code=otp,
        purpose="forgot_password",
        expires_at=datetime.utcnow() + timedelta(minutes=5)
    )
    db.add(otp_entry)
    db.commit()

    send_otp_email(user.email, otp, purpose="forgot_password")
    return {"status": "otp_sent", "message": "Password reset OTP sent to Gmail."}

@router.post("/forgot-password/reset")
def forgot_password_reset(payload: ResetPasswordReq, db: Session = Depends(get_db)):
    otp_record = (
        db.query(OTPCode)
        .filter(OTPCode.email == payload.email, OTPCode.purpose == "forgot_password", OTPCode.is_used == False)
        .order_by(OTPCode.id.desc())
        .first()
    )
    if not otp_record or datetime.utcnow() > otp_record.expires_at or otp_record.otp_code != payload.otp_code:
        raise HTTPException(status_code=400, detail="Invalid or expired OTP")

    user = db.query(User).filter(User.email == payload.email).first()
    user.password_hash = hash_secret(payload.new_password)
    otp_record.is_used = True
    db.commit()

    log_audit(db, user.email, user.role, "PASSWORD_RESET", "Password reset via 6-digit OTP")
    return {"status": "password_updated", "message": "Password updated successfully! You can now login."}

# --- STRICT 4-TIER RBAC USER MANAGEMENT ---

from pydantic import BaseModel
from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session
from backend.database.db import get_db
from backend.database.models import User
from backend.auth.security import hash_secret, get_current_user

class CreateUserSchema(BaseModel):
    full_name: str
    email: str
    password: str
    security_pin: str
    role: str

class UpdateUserRoleSchema(BaseModel):
    new_role: str
    is_active: bool = True

@router.get("/users")
def list_users(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.role not in ["super_admin", "admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    users = db.query(User).all()
    return [
        {"id": u.id, "full_name": u.full_name, "email": u.email, "role": u.role, "is_active": u.is_active, "last_login_ip": getattr(u, "last_login_ip", None) or "Never Logged In"}
        for u in users
    ]

@router.post("/users")
def create_user(payload: CreateUserSchema, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.role not in ["super_admin", "admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    if payload.role == "admin" and current_user.role != "super_admin":
        raise HTTPException(status_code=403, detail="Only Super Admin can create Admin accounts")
    if payload.role not in ["admin", "user", "member"]:
        raise HTTPException(status_code=400, detail="Invalid role selected")
    if len(payload.security_pin.strip()) != 4 or not payload.security_pin.isdigit():
        raise HTTPException(status_code=400, detail="Security PIN must be exactly 4 digits")
    if db.query(User).filter(User.email == payload.email.strip().lower()).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = User(
        full_name=payload.full_name.strip(),
        email=payload.email.strip().lower(),
        password_hash=hash_secret(payload.password),
        security_pin_hash=hash_secret(payload.security_pin.strip()),
        role=payload.role,
        is_active=True
    )
    db.add(new_user)
    db.commit()
    return {"message": f"Account provisioned for {new_user.email} as {new_user.role}"}

@router.put("/users/{user_id}")
def update_user_role(user_id: int, payload: UpdateUserRoleSchema, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.role not in ["super_admin", "admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.role == "super_admin":
        raise HTTPException(status_code=403, detail="Super Admin account is protected")
    if current_user.role == "admin" and (target.role == "admin" or payload.new_role == "admin"):
        raise HTTPException(status_code=403, detail="Only Super Admin can manage Admin roles")

    target.role = payload.new_role
    target.is_active = payload.is_active
    db.commit()
    return {"message": "Role updated successfully"}