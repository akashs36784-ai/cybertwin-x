import os
import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Depends
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from backend.database.db import engine, Base, SessionLocal
from backend.database.models import User
from backend.auth.security import hash_secret, get_current_user
from backend.auth.routes import router as auth_router
from backend.api_routes import router as api_router
from backend.sandbox.sandbox_manager import sandbox_manager
from backend.deception.engine import deception_engine
from backend.owasp_engine import OWASPRuntimeShieldMiddleware, owasp_router

Base.metadata.create_all(bind=engine)

@asynccontextmanager
async def lifespan(app: FastAPI):
    deception_engine.set_loop(asyncio.get_running_loop())
    task = asyncio.create_task(sandbox_manager.monitor_loop())
    yield
    task.cancel()

app = FastAPI(openapi_url=None if os.getenv("RENDER") else "/openapi.json", docs_url=None if os.getenv("RENDER") else "/docs", redoc_url=None if os.getenv("RENDER") else "/redoc", title="CyberTwin-X", version="1.0.0", lifespan=lifespan)
app.add_middleware(OWASPRuntimeShieldMiddleware)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

app.include_router(auth_router)
app.include_router(owasp_router)
app.include_router(api_router)

@app.middleware("http")
async def add_owasp_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["Content-Security-Policy"] = "default-src 'self' https: 'unsafe-inline' 'unsafe-eval' data: blob:; connect-src 'self' ws: wss: https:;"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

def seed_super_admin():
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.role == "super_admin").first():
            db.add(User(
                full_name="Akash Singh (Super Admin)",
                email="akashs36784@gmail.com",
                password_hash=hash_secret("Admin@123"),
                security_pin_hash=hash_secret("2026"),
                role="super_admin",
                is_active=True
            ))
            db.commit()
    finally:
        db.close()

seed_super_admin()

@app.get("/", response_class=HTMLResponse)
def landing_page(request: Request):
    return templates.TemplateResponse(request=request, name="landing.html")

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, current_user: User = Depends(get_current_user)):
    return templates.TemplateResponse(request=request, name="dashboard.html", context={"user": current_user})


from backend.twin_engine.path_routes import router as attack_path_router
app.include_router(attack_path_router)

from backend.auth.edit_user_route import router as edit_user_router
app.include_router(edit_user_router)
