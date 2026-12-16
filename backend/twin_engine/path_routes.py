from fastapi import APIRouter
from pydantic import BaseModel
from backend.twin_engine.path_analyzer import get_attack_path_trace, record_move

router = APIRouter(prefix="/api/attack-path", tags=["Attack Path Tracker"])


class MoveSimReq(BaseModel):
    action: str = "Privilege Escalation Attempt on Internal API"
    zone_step: int = 3
    source_ip: str = "185.220.101.42"
    mitre_id: str = "T1068"
    summary: str = ""


@router.get("/trace")
def attack_path_trace():
    return get_attack_path_trace()


@router.post("/simulate")
def simulate_attacker_move(payload: MoveSimReq):
    return record_move(
        action=payload.action,
        zone_step=payload.zone_step,
        source_ip=payload.source_ip,
        mitre_id=payload.mitre_id,
        summary=payload.summary,
    )
