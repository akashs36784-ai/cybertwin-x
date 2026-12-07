import io, csv
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.db import get_db
from backend.database.models import User, SecurityAlert, AuditLog
from backend.auth.security import get_current_user, require_roles
from backend.auth.routes import log_audit
from backend.sandbox.sandbox_manager import sandbox_manager
from backend.ml_engine.detector import ml_verifier, scan_source_code
from backend.twin_engine.engine import twin_engine
from backend.deception.engine import deception_engine

router = APIRouter(prefix="/api", tags=["CyberTwin-X Operations"])

class SandboxLaunchReq(BaseModel):
    command: str

class CodeScanReq(BaseModel):
    code: str

class DeceptionFeedbackReq(BaseModel):
    target_node: str
    decision: str

@router.get("/overview")
def get_overview(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    role = current_user.role
    twin = twin_engine.get_twin_snapshot()
    alerts = db.query(SecurityAlert).order_by(SecurityAlert.id.desc()).limit(25).all()
    alert_list = [{"id": a.id, "process": a.source_process, "pid": a.pid, "severity": a.severity, "confidence": a.ml_confidence, "anomaly": a.anomaly_score, "description": a.description, "status": a.status, "time": a.created_at.strftime("%H:%M:%S")} for a in alerts]

    audit_list = []
    if role == "super_admin":
        audits = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(30).all()
        audit_list = [{"id": x.id, "actor": x.actor_email, "role": x.actor_role, "action": x.action, "details": x.details, "time": x.timestamp.strftime("%Y-%m-%d %H:%M:%S")} for x in audits]

    return {
        "role": role,
        "twin": twin,
        "deception": {"recommendations": deception_engine.generate_recommendations(), "weights": deception_engine.weights},
        "sessions": list(sandbox_manager.sessions.values()),
        "live_logs": [] if role == "member" else sandbox_manager.live_logs[:30],
        "alerts": alert_list[:5] if role == "member" else alert_list,
        "audits": audit_list
    }

@router.post("/sandbox/launch")
def launch_sandbox(payload: SandboxLaunchReq, current_user: User = Depends(require_roles(["super_admin", "admin"])), db: Session = Depends(get_db)):
    sess = sandbox_manager.launch_app(payload.command, current_user.email)
    log_audit(db, current_user.email, current_user.role, "SANDBOX_LAUNCH", f"PID {sess['pid']}: {payload.command}")
    return sess

@router.post("/sandbox/terminate/{pid}")
def terminate_sandbox(pid: int, current_user: User = Depends(require_roles(["super_admin", "admin"])), db: Session = Depends(get_db)):
    ok = sandbox_manager.terminate_app(pid)
    log_audit(db, current_user.email, current_user.role, "SANDBOX_KILL", f"Terminated PID {pid}")
    return {"terminated": ok, "pid": pid}

@router.post("/ml/retrain")
def retrain_ml(current_user: User = Depends(require_roles(["super_admin"])), db: Session = Depends(get_db)):
    acc = ml_verifier.retrain()
    log_audit(db, current_user.email, current_user.role, "ML_RETRAIN", f"New RF Accuracy: {acc}%")
    return {"status": "retrained", "accuracy": acc}

@router.post("/scanner/scan")
def scan_code(payload: CodeScanReq, current_user: User = Depends(require_roles(["super_admin", "admin", "user"])), db: Session = Depends(get_db)):
    findings = scan_source_code(payload.code)
    log_audit(db, current_user.email, current_user.role, "SAST_CODE_SCAN", f"Found {len(findings)} vulnerabilities")
    return {"findings": findings}

@router.post("/deception/feedback")
def deception_feedback(payload: DeceptionFeedbackReq, current_user: User = Depends(require_roles(["super_admin", "admin"])), db: Session = Depends(get_db)):
    weights = deception_engine.apply_feedback(payload.target_node, payload.decision)
    log_audit(db, current_user.email, current_user.role, "DECEPTION_FEEDBACK", f"{payload.decision.upper()} decoy on {payload.target_node}")
    return {"weights": weights, "recommendations": deception_engine.generate_recommendations()}

@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, current_user: User = Depends(require_roles(["super_admin", "admin"])), db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "QUARANTINED"
    db.commit()
    log_audit(db, current_user.email, current_user.role, "ALERT_QUARANTINED", f"Alert #{alert_id} quarantined")
    return {"status": "QUARANTINED"}

@router.get("/reports/export")
def export_report(current_user: User = Depends(require_roles(["super_admin", "admin", "user"])), db: Session = Depends(get_db)):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Alert ID", "Process", "PID", "Severity", "ML Confidence %", "Anomaly Score", "Status", "Description", "Timestamp"])
    for a in db.query(SecurityAlert).order_by(SecurityAlert.id.desc()).all():
        writer.writerow([a.id, a.source_process, a.pid, a.severity, a.ml_confidence, a.anomaly_score, a.status, a.description, a.created_at])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=cybertwin_x_report.csv"})

@router.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    sandbox_manager.ws_clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        sandbox_manager.ws_clients.discard(websocket)
@router.get("/patent/benchmarks")
def patent_benchmarks(current_user: User = Depends(get_current_user)):
    return deception_engine.get_benchmark_summary()
class UrlScanReq(BaseModel):
    url: str

@router.post("/scanner/url")
def scan_website_url(payload: UrlScanReq, current_user: User = Depends(require_roles(["super_admin", "admin", "user"])), db: Session = Depends(get_db)):
    from backend.ml_engine.web_auditor import audit_website_url
    report = audit_website_url(payload.url)
    total_issues = len(report["loops"]) + len(report["errors"])
    log_audit(db, current_user.email, current_user.role, "WEB_URL_SCAN", f"Scanned {report['url']} | Loops: {len(report['loops'])}, Errors: {len(report['errors'])}")
    if report["loops"] or any(e["severity"] == "CRITICAL" for e in report["errors"]):
        db.add(SecurityAlert(
            source_process="WEB-URL-AUDITOR",
            pid=0,
            severity="CRITICAL",
            ml_confidence=95.0,
            anomaly_score=float(report["risk_score"]),
            description=f"Web Audit Critical Findings on {report['url']}: {len(report['loops'])} loops, {len(report['errors'])} errors"
        ))
        db.commit()
    return report
