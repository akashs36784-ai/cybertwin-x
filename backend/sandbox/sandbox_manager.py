import os
import time
import asyncio
import subprocess
import psutil
from datetime import datetime
from backend.ml_engine.detector import ml_verifier, calc_entropy
from backend.database.db import SessionLocal
from backend.database.models import SecurityAlert

SUSPICIOUS_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "nc.exe", "ncat.exe", "whoami.exe"}
SUSPICIOUS_PORTS = {4444, 1337, 5555, 6666, 7777, 8081, 9001, 31337}

class SandboxManager:
    def __init__(self):
        self.sessions = {}
        self.live_logs = []
        self.ws_clients = set()

    async def broadcast(self, payload: dict):
        dead = []
        for ws in list(self.ws_clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.ws_clients.discard(ws)

    def launch_app(self, command: str, launched_by: str) -> dict:
        proc = subprocess.Popen(command, shell=True)
        pid = proc.pid
        self.sessions[pid] = {
            "pid": pid,
            "command": command,
            "launched_by": launched_by,
            "status": "RUNNING",
            "started_at": datetime.utcnow().strftime("%H:%M:%S"),
            "alerts_count": 0
        }
        return self.sessions[pid]

    def terminate_app(self, pid: int) -> bool:
        try:
            parent = psutil.Process(pid)
            for child in parent.children(recursive=True):
                child.kill()
            parent.kill()
            if pid in self.sessions:
                self.sessions[pid]["status"] = "TERMINATED"
            return True
        except Exception:
            if pid in self.sessions:
                self.sessions[pid]["status"] = "EXITED"
            return False

    def inspect_process_tree(self, pid: int) -> dict | None:
        try:
            proc = psutil.Process(pid)
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                self.sessions[pid]["status"] = "EXITED"
                return None

            children = proc.children(recursive=True)
            child_names = [c.name().lower() for c in children if c.is_running()]
            has_shell = 1 if any(name in SUSPICIOUS_SHELLS for name in child_names) else 0

            conns = proc.net_connections(kind="inet")
            for c in children:
                try:
                    conns.extend(c.net_connections(kind="inet"))
                except Exception:
                    pass

            outbound = [c for c in conns if c.status == "ESTABLISHED"]
            listening = [c for c in conns if c.status == "LISTEN"]
            susp_port = 1 if any((c.raddr and c.raddr.port in SUSPICIOUS_PORTS) or (c.laddr and c.laddr.port in SUSPICIOUS_PORTS) for c in conns) else 0

            cmdline_str = " ".join(proc.cmdline()) if proc.cmdline() else self.sessions[pid]["command"]
            features = {
                "cpu_percent": round(proc.cpu_percent(interval=0.05), 2),
                "memory_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                "num_children": len(children),
                "has_shell_child": has_shell,
                "outbound_conns": len(outbound),
                "listening_ports": len(listening),
                "suspicious_port": susp_port,
                "cmd_entropy": calc_entropy(cmdline_str)
            }
            ml_result = ml_verifier.verify_event(features)
            return {
                "pid": pid,
                "app": self.sessions[pid]["command"],
                "children": child_names,
                "features": features,
                "ml": ml_result,
                "timestamp": datetime.utcnow().strftime("%H:%M:%S")
            }
        except psutil.NoSuchProcess:
            if pid in self.sessions:
                self.sessions[pid]["status"] = "EXITED"
            return None

    async def monitor_loop(self):
        from backend.deception.engine import deception_engine
        while True:
            for pid, info in list(self.sessions.items()):
                if info["status"] != "RUNNING":
                    continue
                t0 = time.perf_counter()
                telemetry = self.inspect_process_tree(pid)
                if not telemetry:
                    continue
                deception_engine.record_benchmark((time.perf_counter() - t0) * 1000, telemetry["ml"]["is_threat"])

                self.live_logs.insert(0, telemetry)
                self.live_logs = self.live_logs[:80]

                if telemetry["ml"]["is_threat"]:
                    info["alerts_count"] += 1
                    db = SessionLocal()
                    try:
                        desc = f"Unauthorized behavior in PID {pid} ({info['command']}): {telemetry['ml']['threat_type']} | Children: {telemetry['children']}"
                        alert = SecurityAlert(
                            source_process=info["command"],
                            pid=pid,
                            severity=telemetry["ml"]["severity"],
                            ml_confidence=telemetry["ml"]["ml_confidence"],
                            anomaly_score=telemetry["ml"]["anomaly_score"],
                            description=desc
                        )
                        db.add(alert)
                        db.commit()
                    finally:
                        db.close()

                await self.broadcast({"type": "telemetry", "data": telemetry, "sessions": list(self.sessions.values())})
            await asyncio.sleep(1.5)

sandbox_manager = SandboxManager()
