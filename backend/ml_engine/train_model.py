import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

os.makedirs("models_saved", exist_ok=True)

def generate_telemetry_dataset(n_samples=6000):
    np.random.seed(42)
    rows = []
    for _ in range(n_samples):
        r = np.random.rand()
        if r < 0.65:  # 0: NORMAL_ACTIVITY
            rows.append([np.random.uniform(0.1, 18.0), np.random.uniform(15, 350), np.random.randint(0, 2), 0, np.random.randint(0, 3), np.random.randint(0, 2), 0, np.random.uniform(1.2, 3.1), 0])
        elif r < 0.76:  # 1: UNAUTHORIZED_CHILD_SHELL
            rows.append([np.random.uniform(10.0, 55.0), np.random.uniform(50, 500), np.random.randint(1, 6), 1, np.random.randint(0, 4), np.random.randint(0, 2), 0, np.random.uniform(3.4, 4.9), 1])
        elif r < 0.85:  # 2: C2_REVERSE_SHELL_SOCKET
            rows.append([np.random.uniform(5.0, 45.0), np.random.uniform(40, 400), np.random.randint(1, 5), 1, np.random.randint(2, 12), np.random.randint(0, 2), 1, np.random.uniform(3.6, 5.0), 2])
        elif r < 0.93:  # 3: PORT_SCAN_ENUMERATION
            rows.append([np.random.uniform(15.0, 65.0), np.random.uniform(60, 450), np.random.randint(0, 4), 0, np.random.randint(12, 50), np.random.randint(2, 15), 1, np.random.uniform(2.8, 4.5), 3])
        else:  # 4: RESOURCE_HIJACK_INJECTION
            rows.append([np.random.uniform(75.0, 99.9), np.random.uniform(800, 3500), np.random.randint(2, 10), np.random.randint(0, 2), np.random.randint(1, 8), np.random.randint(0, 3), 0, np.random.uniform(3.2, 4.8), 4])

    cols = ["cpu_percent", "memory_mb", "num_children", "has_shell_child", "outbound_conns", "listening_ports", "suspicious_port", "cmd_entropy", "label"]
    return pd.DataFrame(rows, columns=cols)

def train_models():
    df = generate_telemetry_dataset()
    X = df.drop("label", axis=1)
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    rf = RandomForestClassifier(n_estimators=120, max_depth=12, random_state=42)
    rf.fit(X_train_scaled, y_train)
    acc = accuracy_score(y_test, rf.predict(X_test_scaled))

    iso = IsolationForest(n_estimators=100, contamination=0.12, random_state=42)
    iso.fit(X_train_scaled[y_train == 0])

    joblib.dump(rf, "models_saved/cybertwin_rf.joblib")
    joblib.dump(iso, "models_saved/cybertwin_if.joblib")
    joblib.dump(scaler, "models_saved/scaler.joblib")
    print(f"[ML TRAINED] Random Forest Accuracy: {acc*100:.2f}% | Saved to models_saved/")
    return round(acc * 100, 2)

if __name__ == "__main__":
    train_models()
