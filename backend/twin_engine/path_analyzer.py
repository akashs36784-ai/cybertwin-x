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


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


def _default_baseline() -> List[Dict[str, Any]]:
    return [
        {
            "move_no": 1,
            "timestamp": _now_utc(),
            "source_ip": "185.220.101.42",
            "action": "External Perimeter Recon & Header Probe",
            "mitre_id": "T1595.002",
            "zone_step": 1,
            "zone_name": "Edge Gateway & WAF",
            "confidence": 96,
            "outcome": "BLOCKED_AT_EDGE",
            "summary": "Edge WAF logged automated recon scan; all 4 inner security zones remain untouched.",
        }
    ]


_LIVE_MOVES: List[Dict[str, Any]] = _default_baseline()


def record_move(
    action: str,
    zone_step: int,
    source_ip: str = "185.220.101.42",
    mitre_id: str = "T1059",
    summary: str = "",
) -> Dict[str, Any]:
    clamped_step = max(1, min(5, int(zone_step)))
    zone_info = SYSTEM_ZONES[clamped_step - 1]
    move = {
        "move_no": len(_LIVE_MOVES) + 1,
        "timestamp": _now_utc(),
        "source_ip": source_ip,
        "action": action,
        "mitre_id": mitre_id,
        "zone_step": clamped_step,
        "zone_name": zone_info["name"],
        "confidence": 98,
        "outcome": "CRITICAL_BREACH"
        if clamped_step >= 4
        else ("TRAPPED_IN_HONEYPOT" if clamped_step == 3 else "PROBED"),
        "summary": summary
        or f"Real-time telemetry: attacker progressed to {zone_info['name']}.",
    }
    _LIVE_MOVES.append(move)
    return get_attack_path_trace()


def reset_moves() -> Dict[str, Any]:
    global _LIVE_MOVES
    _LIVE_MOVES = _default_baseline()
    return get_attack_path_trace()


def get_attack_path_trace() -> Dict[str, Any]:
    moves = _LIVE_MOVES or _default_baseline()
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
        "server_time": _now_utc(),
        "current_stage": max_step,
        "total_stages": len(SYSTEM_ZONES),
        "penetration_percent": penetration_pct,
        "current_location": active_zone["name"],
        "containment_status": "PERIMETER SECURE"
        if max_step == 1
        else ("CONTAINED AT DECEPTION TIER" if contained else "CRITICAL LATERAL BREACH"),
        "crown_jewel_safe": max_step < 5,
        "headline": f"Attacker abhi tak Zone {max_step} ({active_zone['name']}) tak pahucha hai ? {5 - max_step} inner layers completely safe hain.",
        "zones": zones_state,
        "moves": moves,
    }
