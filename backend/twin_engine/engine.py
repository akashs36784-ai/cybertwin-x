import psutil
import networkx as nx
from backend.sandbox.sandbox_manager import sandbox_manager

BASE_TOPOLOGY = [
    {"id": "EDGE-FIREWALL", "label": "Edge Firewall", "type": "gateway", "criticality": 5, "exposure": 0.9},
    {"id": "WEB-DMZ-01", "label": "Web Portal (DMZ)", "type": "server", "criticality": 6, "exposure": 0.75},
    {"id": "API-GATEWAY", "label": "Core API Gateway", "type": "service", "criticality": 7, "exposure": 0.55},
    {"id": "HOST-ENDPOINT", "label": "Local Host (Sandbox)", "type": "endpoint", "criticality": 7, "exposure": 0.65},
    {"id": "AUTH-SERVER", "label": "IAM / OTP Server", "type": "server", "criticality": 9, "exposure": 0.35},
    {"id": "CROWN-JEWEL-DB", "label": "Enterprise Vault DB", "type": "database", "criticality": 10, "exposure": 0.25},
]

BASE_EDGES = [
    ("EDGE-FIREWALL", "WEB-DMZ-01", 0.75),
    ("EDGE-FIREWALL", "HOST-ENDPOINT", 0.55),
    ("WEB-DMZ-01", "API-GATEWAY", 0.70),
    ("HOST-ENDPOINT", "API-GATEWAY", 0.65),
    ("API-GATEWAY", "AUTH-SERVER", 0.60),
    ("API-GATEWAY", "CROWN-JEWEL-DB", 0.50),
    ("AUTH-SERVER", "CROWN-JEWEL-DB", 0.85),
]

class DigitalTwinEngine:
    def build_graph(self) -> nx.DiGraph:
        G = nx.DiGraph()
        open_ports = len([c for c in psutil.net_connections(kind="inet") if c.status == "LISTEN"])
        boost = min(0.25, open_ports * 0.01)

        for node in BASE_TOPOLOGY:
            exp = min(1.0, node["exposure"] + (boost if node["id"] == "HOST-ENDPOINT" else 0.0))
            G.add_node(node["id"], label=node["label"], type=node["type"], criticality=node["criticality"], exposure=round(exp, 2), threat=0.2)

        for u, v, prob in BASE_EDGES:
            G.add_edge(u, v, prob=prob, weight=round(1.01 - prob, 3))

        for pid, sess in sandbox_manager.sessions.items():
            if sess["status"] == "RUNNING":
                nid = f"SANDBOX-{pid}"
                is_alert = sess.get("alerts_count", 0) > 0
                G.add_node(nid, label=f"App PID:{pid}", type="sandbox_alert" if is_alert else "sandbox", criticality=6, exposure=0.85, threat=0.95 if is_alert else 0.3, cmd=sess["command"])
                G.add_edge(nid, "HOST-ENDPOINT", prob=0.90 if is_alert else 0.45, weight=0.10 if is_alert else 0.55)
                if is_alert:
                    G.nodes["HOST-ENDPOINT"]["threat"] = 0.88

        for n, d in G.nodes(data=True):
            G.nodes[n]["risk_score"] = min(100.0, round(d["criticality"] * d["exposure"] * d["threat"] * 10, 1))
        return G

    def predict_attack_paths(self, G: nx.DiGraph, target: str = "CROWN-JEWEL-DB") -> list:
        alert_sources = [n for n, d in G.nodes(data=True) if d["type"] == "sandbox_alert"]
        sources = alert_sources if alert_sources else [n for n, d in G.nodes(data=True) if d["type"] in ["gateway", "sandbox"]]
        paths_out = []
        for src in sources:
            if nx.has_path(G, src, target):
                for path in nx.all_simple_paths(G, src, target, cutoff=5):
                    prob = 1.0
                    for i in range(len(path) - 1):
                        prob *= G[path[i]][path[i + 1]]["prob"]
                    avg_risk = sum(G.nodes[p]["risk_score"] for p in path) / len(path)
                    paths_out.append({
                        "source": src,
                        "target": target,
                        "path": path,
                        "probability": round(prob * 100, 1),
                        "path_risk": round((prob * 60) + (avg_risk * 0.4), 2)
                    })
        paths_out.sort(key=lambda x: x["path_risk"], reverse=True)
        return paths_out[:3]

    def get_twin_snapshot(self) -> dict:
        G = self.build_graph()
        paths = self.predict_attack_paths(G)
        top_edges = set()
        entry_info = {"node": "EDGE-FIREWALL", "vector": "External Perimeter Exposure (No Active Breach)", "status": "MONITORING"}
        next_target = {"node": "WEB-DMZ-01", "probability": 75.0, "final_goal": "CROWN-JEWEL-DB"}

        if paths:
            p = paths[0]["path"]
            top_edges = {(p[i], p[i + 1]) for i in range(len(p) - 1)}
            src_node = p[0]
            src_data = G.nodes[src_node]
            if src_data.get("type") == "sandbox_alert":
                entry_info = {
                    "node": src_node,
                    "vector": f"Malicious Process Execution ({src_data.get('cmd', 'Sandbox App')})",
                    "status": "COMPROMISED_ENTRY"
                }
            if len(p) > 1:
                hop = p[2] if (len(p) > 2 and p[0].startswith("SANDBOX-")) else p[1]
                prev = p[1] if hop == p[2] else p[0]
                edge_prob = round(G[prev][hop]["prob"] * 100, 1)
                next_target = {
                    "node": f"{hop} ({G.nodes[hop]['label']})",
                    "raw_id": hop,
                    "probability": edge_prob,
                    "final_goal": "CROWN-JEWEL-DB (Enterprise Vault)"
                }

        nodes = []
        for n, d in G.nodes(data=True):
            role_tag = "ENTRY" if n == entry_info["node"] else ("NEXT" if n == next_target.get("raw_id") else "")
            nodes.append({"id": n, "role_tag": role_tag, **d})

        edges = [{"from": u, "to": v, "prob": d["prob"], "is_attack_path": (u, v) in top_edges} for u, v, d in G.edges(data=True)]
        return {
            "nodes": nodes,
            "edges": edges,
            "attack_paths": paths,
            "entry_point": entry_info,
            "next_target": next_target,
            "overall_risk": round(max([n["risk_score"] for n in nodes], default=0.0), 1)
        }

twin_engine = DigitalTwinEngine()
