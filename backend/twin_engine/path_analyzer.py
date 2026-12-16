from datetime import datetime, timezone
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

SYSTEM_ZONES = [
    {
        "id": "zone_1_edge",
        "step": 1,
        "name": "Edge Gateway & WAF",
        "subtitle": "External Perimeter Ingress",
        "mitre": "TA0043 / T1595",
    },
    {
        "id": "zone_2_api",
        "step": 2,
        "name": "Web & API Gateway",
        "subtitle": "Auth & Application Layer",
        "mitre": "TA0001 / T1190",
    },
    {
        "id": "zone_3_deception",
        "step": 3,
        "name": "DMZ & Honeypot Decoys",
        "subtitle": "Ports :2222 / :8443 Trap",
        "mitre": "TA0008 / T1021",
    },
    {
        "id": "zone_4_internal",
        "step": 4,
        "name": "Internal Auth & Session Core",
        "subtitle": "Zero-Trust Token Vault",
        "mitre": "TA0004 / T1078",
    },
    {
        "id": "zone_5_crown",
        "step": 5,
        "name": "Crown Jewel Database",
        "subtitle": "Encrypted SQLite & Audit Store",
        "mitre": "TA0010 / T1005",
    },
]

_LIVE_MOVES: List[Dict[str, Any]] = [
    {
        "move_no": 1,
        "timestamp": "10:41:04 UTC",
        "source_ip": "185.220.101.42",
        "action": "Automated Subdomain & Endpoint Reconnaissance",
        "mitre_id": "T1595.002",
        "zone_step": 1,
        "zone_name": "Edge Gateway & WAF",
        "confidence": 96,
        "outcome": "BREACHED_PERIMETER",
        "summary": "Attacker mapped public routes and probed server response headers.",
    },
    {
        "move_no": 2,
        "timestamp": "10:41:19 UTC",
        "source_ip": "185.220.101.42",
        "action": "SQLi & Credential Stuffing Payload on Auth Endpoint",
        "mitre_id": "T1190",
        "zone_step": 2,
        "zone_name": "Web & API Gateway",
        "confidence": 92,
        "outcome": "FLAGGED_BY_ML",
        "summary": "Dual-ML detector flagged anomalous entropy; request diverted to deception tier.",
    },
    {
        "move_no": 3,
        "timestamp": "10:41:28 UTC",
        "source_ip": "185.220.101.42",
        "action": "Lateral Movement Attempt to Internal Service (:2222)",
        "mitre_id": "T1021",
        "zone_step": 3,
        "zone_name": "DMZ & Honeypot Decoys",
        "confidence": 99,
        "outcome": "TRAPPED_IN_HONEYPOT",
        "summary": "Attacker isolated inside Host-Endpoint decoy; deeper internal zones remain unreached.",
    },
]


def _read_db_events() -> List[Dict[str, Any]]:
    db_path = Path("cybertwin_x.db")
    if not db_path.exists():
        return []
    events: List[Dict[str, Any]] = []
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for tbl in ("audit_logs", "threat_logs", "security_events"):
            if tbl in tables:
                rows = conn.execute(f"SELECT * FROM {tbl} ORDER BY rowid DESC LIMIT 8").fetchall()
                for idx, row in enumerate(reversed(rows), 1):
                    d = dict(row)
                    detail = str(d.get("details") or d.get("action") or d.get("event_type") or "Security telemetry event")
                    low = detail.lower()
                    step = 1
                    if any(k in low for k in ("honeypot", "decoy", "2222", "8443")):
                        step = 3
                    elif any(k in low for k in ("otp", "password", "token", "privilege", "admin")):
                        step = 4
                    elif any(k in low for k in ("sqli", "xss", "scan", "audit", "login", "failed")):
                        step = 2
                    events.append({
                        "move_no": idx,
                        "timestamp": str(d.get("timestamp") or d.get("created_at") or datetime.now(timezone.utc).strftime("%H:%M:%S UTC")),
                        "source_ip": str(d.get("ip_address") or d.get("user_email") or "External Probe"),
                        "action": detail[:90],
                        "mitre_id": "T1021" if step == 3 else ("T1190" if step == 2 else "T1595"),
                        "zone_step": step,
                        "zone_name": SYSTEM_ZONES[step - 1]["name"],
                        "confidence": 94,
                        "outcome": "TRAPPED_IN_HONEYPOT" if step == 3 else "DETECTED",
                        "summary": f"Telemetry recorded at {SYSTEM_ZONES[step - 1]['name']}.",
                    })
                if events:
                    break
        conn.close()
    except Exception:
        return []
    return events


def record_move(action: str, zone_step: int, source_ip: str = "103.44.19.88", mitre_id: str = "T1059", summary: str = "") -> Dict[str, Any]:
    clamped_step = max(1, min(5, int(zone_step)))
    zone_info = SYSTEM_ZONES[clamped_step - 1]
    move = {
        "move_no": len(_LIVE_MOVES) + 1,
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "source_ip": source_ip,
        "action": action,
        "mitre_id": mitre_id,
        "zone_step": clamped_step,
        "zone_name": zone_info["name"],
        "confidence": 97,
        "outcome": "CRITICAL_BREACH" if clamped_step >= 4 else ("TRAPPED_IN_HONEYPOT" if clamped_step == 3 else "PROBED"),
        "summary": summary or f"Attacker progressed to {zone_info['name']}.",
    }
    _LIVE_MOVES.append(move)
    return get_attack_path_trace()


def get_attack_path_trace() -> Dict[str, Any]:
    moves = _LIVE_MOVES if len(_LIVE_MOVES) > 3 else (_read_db_events() or _LIVE_MOVES)
    max_step = max((m["zone_step"] for m in moves), default=1)
    active_zone = SYSTEM_ZONES[max_step - 1]

    zones_state = []
    for z in SYSTEM_ZONES:
        if z["step"] < max_step:
            status = "breached"
            badge = "BYPASSED"
        elif z["step"] == max_step:
            status = "active_here"
            badge = "CURRENT ATTACKER POSITION"
        else:
            status = "protected"
            badge = "UNREACHED / SAFE"
        zones_state.append({**z, "status": status, "badge": badge})

    penetration_pct = int((max_step / len(SYSTEM_ZONES)) * 100)
    contained = max_step <= 3

    return {
        "current_stage": max_step,
        "total_stages": len(SYSTEM_ZONES),
        "penetration_percent": penetration_pct,
        "current_location": active_zone["name"],
        "containment_status": "CONTAINED AT DECEPTION TIER" if contained else "CRITICAL LATERAL BREACH",
        "crown_jewel_safe": max_step < 5,
        "headline": f"Attacker abhi tak Zone {max_step} ({active_zone['name']}) tak pahucha hai ? {5 - max_step} inner layers completely safe hain.",
        "zones": zones_state,
        "moves": moves,
    }
