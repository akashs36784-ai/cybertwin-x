import time, subprocess
print("[DEMO APP] Starting simulated untrusted application inside CyberTwin-X Sandbox...")
time.sleep(2)
# Spawns unauthorized child shell to trigger Real-Time ML Alert
p = subprocess.Popen(["cmd.exe", "/c", "timeout /t 25 >nul"])
print(f"[DEMO APP] Spawned unauthorized child shell PID: {p.pid}")
time.sleep(25)
