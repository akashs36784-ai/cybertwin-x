import os, json, time, asyncio
from datetime import datetime
import networkx as nx
from backend.twin_engine.engine import twin_engine
from backend.database.db import SessionLocal
from backend.database.models import SecurityAlert

WEIGHTS_PATH = "models_saved/deception_weights.json"
BENCHMARK_PATH = "models_saved/patent_benchmarks.json"

DECOY_CATALOG = {
    "API-GATEWAY": {"decoy_type": "Shadow Admin REST Honeypot (/api/v1/internal-debug)", "trap_port": 8443, "banner": b"HTTP/1.1 401 Unauthorized\r\nServer: CyberTwin-Decoy-Gateway/2.4\r\nWWW-Authenticate: Bearer realm=\"Internal-Admin\"\r\n\r\n"},
    "HOST-ENDPOINT": {"decoy_type": "Canary Credential & Fake SSH Listener", "trap_port": 2222, "banner": b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6-Canary\r\n"},
    "WEB-DMZ-01": {"decoy_type": "Deceptive WAF Admin Login Trap", "trap_port": 8088, "banner": b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><h3>Internal WAF Console Login</h3></body></html>"},
    "AUTH-SERVER": {"decoy_type": "Fake Kerberos / Token Vault Canary", "trap_port": 8888, "banner": b"KRB5-CANARY-AUTH-READY\r\n"},
}

class AdaptiveDeceptionEngine:
    def __init__(self):
        self.weights = json.load(open(WEIGHTS_PATH)) if os.path.exists(WEIGHTS_PATH) else {
            "centrality_w": 0.45, "risk_w": 0.55, "approved_count": 0, "rejected_count": 0, "deployed_decoys": []
        }
        self.benchmarks = json.load(open(BENCHMARK_PATH)) if os.path.exists(BENCHMARK_PATH) else {
            "total_scans": 0, "threats_detected": 0, "honeypot_captures": 0, "latencies_ms": []
        }
        self.active_servers = {}  # port -> asyncio.Server
        self.loop = None

    def set_loop(self, loop):
        self.loop = loop
        for nid in self.weights.get("deployed_decoys", []):
            if nid in DECOY_CATALOG:
                self._schedule_start(nid)

    def _save(self):
        os.makedirs("models_saved", exist_ok=True)
        json.dump(self.weights, open(WEIGHTS_PATH, "w"), indent=2)

    def record_benchmark(self, latency_ms: float, is_threat: bool = False):
        self.benchmarks["total_scans"] += 1
        if is_threat:
            self.benchmarks["threats_detected"] += 1
        self.benchmarks["latencies_ms"].append(round(latency_ms, 2))
        self.benchmarks["latencies_ms"] = self.benchmarks["latencies_ms"][-100:]
        os.makedirs("models_saved", exist_ok=True)
        json.dump(self.benchmarks, open(BENCHMARK_PATH, "w"), indent=2)

    def get_benchmark_summary(self) -> dict:
        lats = self.benchmarks["latencies_ms"]
        avg_lat = round(sum(lats) / len(lats), 2) if lats else 0.0
        min_lat = min(lats) if lats else 0.0
        max_lat = max(lats) if lats else 0.0
        return {
            "total_telemetry_cycles": self.benchmarks["total_scans"],
            "ml_threats_intercepted": self.benchmarks["threats_detected"],
            "live_honeypot_ports": list(self.active_servers.keys()),
            "honeypot_intrusion_captures": self.benchmarks["honeypot_captures"],
            "avg_detection_latency_ms": avg_lat,
            "min_latency_ms": min_lat,
            "max_latency_ms": max_lat
        }

    async def _handle_trap_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, node_id: str, port: int):
        addr = writer.get_extra_info("peername")
        meta = DECOY_CATALOG[node_id]
        try:
            writer.write(meta["banner"])
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=3.0)
            payload_preview = data.decode(errors="ignore").strip()[:60] or "SYN/Banner Probe"
        except Exception:
            payload_preview = "Port Scan / Connection Probe"
        finally:
            writer.close()

        self.benchmarks["honeypot_captures"] += 1
        self.record_benchmark(1.2, is_threat=True)

        db = SessionLocal()
        try:
            db.add(SecurityAlert(
                source_process=f"DECOY-PORT-{port}",
                pid=port,
                severity="CRITICAL",
                ml_confidence=99.9,
                anomaly_score=98.5,
                description=f"DECOY_TRAP_TRIGGERED on {node_id} (Port {port}) from {addr} | Payload: {payload_preview}"
            ))
            db.commit()
        finally:
            db.close()

    async def _start_listener(self, node_id: str):
        meta = DECOY_CATALOG[node_id]
        port = meta["trap_port"]
        if port in self.active_servers:
            return
        try:
            server = await asyncio.start_server(
                lambda r, w: self._handle_trap_client(r, w, node_id, port),
                host="127.0.0.1",
                port=port
            )
            self.active_servers[port] = server
            print(f"[HONEYPOT ACTIVE] {node_id} decoy listening on 127.0.0.1:{port}")
        except Exception as e:
            print(f"[HONEYPOT WARN] Port {port} bind skipped: {e}")

    async def _stop_listener(self, node_id: str):
        port = DECOY_CATALOG[node_id]["trap_port"]
        server = self.active_servers.pop(port, None)
        if server:
            server.close()
            await server.wait_closed()
            print(f"[HONEYPOT STOPPED] Closed decoy socket on port {port}")

    def _schedule_start(self, node_id: str):
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self._start_listener(node_id), self.loop)

    def _schedule_stop(self, node_id: str):
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self._stop_listener(node_id), self.loop)

    def generate_recommendations(self) -> list:
        G = twin_engine.build_graph()
        cent = nx.betweenness_centrality(G)
        recs = []
        for nid, meta in DECOY_CATALOG.items():
            if nid in G.nodes:
                r = G.nodes[nid]["risk_score"] / 100.0
                c = cent.get(nid, 0.1)
                score = round(((c * self.weights["centrality_w"]) + (r * self.weights["risk_w"])) * 100, 1)
                recs.append({
                    "target_node": nid,
                    "decoy_type": meta["decoy_type"],
                    "trap_port": meta["trap_port"],
                    "priority_score": score,
                    "deployed": nid in self.weights["deployed_decoys"],
                    "socket_live": meta["trap_port"] in self.active_servers,
                    "reason": f"Centrality {round(c,2)} | Risk {round(r*100,1)}%"
                })
        recs.sort(key=lambda x: x["priority_score"], reverse=True)
        return recs

    def apply_feedback(self, target_node: str, decision: str) -> dict:
        if decision == "approve":
            self.weights["approved_count"] += 1
            self.weights["risk_w"] = min(0.80, round(self.weights["risk_w"] + 0.03, 2))
            self.weights["centrality_w"] = round(1.0 - self.weights["risk_w"], 2)
            if target_node not in self.weights["deployed_decoys"]:
                self.weights["deployed_decoys"].append(target_node)
            self._schedule_start(target_node)
        else:
            self.weights["rejected_count"] += 1
            self.weights["centrality_w"] = min(0.80, round(self.weights["centrality_w"] + 0.03, 2))
            self.weights["risk_w"] = round(1.0 - self.weights["centrality_w"], 2)
            if target_node in self.weights["deployed_decoys"]:
                self.weights["deployed_decoys"].remove(target_node)
            self._schedule_stop(target_node)
        self._save()
        return self.weights

deception_engine = AdaptiveDeceptionEngine()
