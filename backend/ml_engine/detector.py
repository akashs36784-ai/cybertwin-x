import os
import re
import math
import joblib
import numpy as np
from backend.ml_engine.train_model import train_models

LABELS = {
    0: "NORMAL_ACTIVITY",
    1: "UNAUTHORIZED_CHILD_SHELL",
    2: "C2_REVERSE_SHELL_SOCKET",
    3: "PORT_SCAN_ENUMERATION",
    4: "RESOURCE_HIJACK_INJECTION"
}

def calc_entropy(text: str) -> float:
    if not text:
        return 1.5
    probs = [text.count(c) / len(text) for c in set(text)]
    return round(-sum(p * math.log2(p) for p in probs), 3)

class RealTimeMLVerifier:
    def __init__(self):
        if not os.path.exists("models_saved/cybertwin_rf.joblib"):
            train_models()
        self.load()

    def load(self):
        self.rf = joblib.load("models_saved/cybertwin_rf.joblib")
        self.iso = joblib.load("models_saved/cybertwin_if.joblib")
        self.scaler = joblib.load("models_saved/scaler.joblib")

    def retrain(self):
        acc = train_models()
        self.load()
        return acc

    def verify_event(self, features: dict) -> dict:
        vec = np.array([[
            features.get("cpu_percent", 1.0),
            features.get("memory_mb", 40.0),
            features.get("num_children", 0),
            features.get("has_shell_child", 0),
            features.get("outbound_conns", 0),
            features.get("listening_ports", 0),
            features.get("suspicious_port", 0),
            features.get("cmd_entropy", 2.0)
        ]])
        scaled = self.scaler.transform(vec)
        pred_class = int(self.rf.predict(scaled)[0])
        probs = self.rf.predict_proba(scaled)[0]
        confidence = round(float(np.max(probs)) * 100, 2)

        iso_raw = float(self.iso.decision_function(scaled)[0])
        anomaly_score = round(max(0.0, min(100.0, (0.2 - iso_raw) * 150)), 2)

        threat_label = LABELS.get(pred_class, "UNKNOWN_ANOMALY")
        is_threat = (pred_class != 0) or (anomaly_score > 78.0)

        severity = "LOW"
        if is_threat:
            if pred_class in [1, 2] or confidence > 85:
                severity = "CRITICAL"
            elif pred_class in [3, 4] or confidence > 65:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

        return {
            "is_threat": is_threat,
            "threat_type": threat_label if pred_class != 0 else ("ZERO_DAY_ANOMALY" if is_threat else "NORMAL_ACTIVITY"),
            "ml_confidence": confidence,
            "anomaly_score": anomaly_score,
            "severity": severity
        }

def scan_source_code(code_text: str) -> list:
    patterns = [
        (r"eval\(|exec\(", "CRITICAL", "Dynamic code execution (eval/exec) detected"),
        (r"subprocess\.Popen|os\.system\(", "HIGH", "OS Command execution sink detected"),
        (r"socket\.socket\(.*SOCK_STREAM", "MEDIUM", "Raw TCP socket instantiation detected"),
        (r"password\s*=\s*['\"][^'\"]+['\"]|api_key\s*=", "HIGH", "Hardcoded secret/credential found"),
        (r"SELECT\s+.*\+\s*|f['\"]SELECT\s+.*\{", "CRITICAL", "Potential SQL Injection string concatenation"),
        (r"pickle\.loads\(|yaml\.load\(", "HIGH", "Insecure deserialization vulnerability")
    ]
    findings = []
    for idx, line in enumerate(code_text.splitlines(), start=1):
        for regex, sev, desc in patterns:
            if re.search(regex, line, re.IGNORECASE):
                findings.append({"line": idx, "severity": sev, "issue": desc, "snippet": line.strip()[:90]})
    return findings

ml_verifier = RealTimeMLVerifier()
