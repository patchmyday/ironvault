#!/usr/bin/env python3
"""IronVault quick integration test — runs server as subprocess with hard timeout."""
import subprocess, sys, time, shutil, signal, json
from pathlib import Path

PORT = 19877
HOME = "/tmp/ironvault_quicktest"
PASS = "test-passphrase-12345678"
BASE = f"http://127.0.0.1:{PORT}"

# Clean
if Path(HOME).exists():
    shutil.rmtree(HOME)
Path(HOME).mkdir(parents=True)

# Start server
import os
env = os.environ.copy()
env["IRONVAULT_HOME"] = HOME
env["PYTHONPATH"] = "/root/ironvault"

proc = subprocess.Popen(
    [sys.executable, "-c",
     f"import uvicorn, os; os.environ['IRONVAULT_HOME']='{HOME}'; "
     f"from ironvault.server import app; uvicorn.run(app, host='127.0.0.1', port={PORT}, log_level='warning')"],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
)

# Wait for ready (max 5s)
import httpx
for i in range(20):
    try:
        r = httpx.get(f"{BASE}/health", timeout=0.5)
        if r.status_code == 200:
            break
    except:
        pass
    time.sleep(0.25)
else:
    proc.kill()
    _, err = proc.communicate(timeout=3)
    print(f"FAIL: Server didn't start: {err.decode()[:500]}")
    sys.exit(1)

print("✓ Server running")

try:
    # Health
    r = httpx.get(f"{BASE}/health", timeout=5)
    assert r.status_code == 200
    print("✓ Health OK")

    # Init
    r = httpx.post(f"{BASE}/v1/init", json={"passphrase": PASS}, timeout=5)
    assert r.status_code == 200, f"Init failed: {r.status_code} {r.text}"
    print(f"✓ Init OK: {r.json().get('message','')}")

    # Status
    r = httpx.get(f"{BASE}/v1/status", timeout=5)
    assert r.status_code == 200
    print(f"✓ Status OK: locked={r.json().get('locked')}")

    # Unlock
    r = httpx.post(f"{BASE}/v1/unlock", json={"passphrase": PASS}, timeout=5)
    assert r.status_code == 200
    print(f"✓ Unlock OK")

    # Store secret
    r = httpx.post(f"{BASE}/v1/secrets", json={"name": "api_key", "value": "sk-test-123"}, timeout=5)
    assert r.status_code in (200, 201), f"Store failed: {r.status_code} {r.text}"
    print(f"✓ Store secret OK")

    # Get secret
    r = httpx.get(f"{BASE}/v1/secrets/api_key", timeout=5)
    assert r.status_code == 200
    assert r.json()["value"] == "sk-test-123"
    print(f"✓ Get secret OK: value matches")

    # List secrets
    r = httpx.get(f"{BASE}/v1/secrets", timeout=5)
    assert r.status_code == 200
    assert len(r.json()) >= 1
    print(f"✓ List secrets OK: {len(r.json())} secrets")

    # Register client
    r = httpx.post(f"{BASE}/v1/auth/register", json={"app_name": "test-app"}, timeout=5)
    assert r.status_code == 200, f"Register failed: {r.status_code} {r.text}"
    creds = r.json()
    print(f"✓ Register client OK: {creds.get('client_id','?')[:15]}")

    # Get token
    r = httpx.post(f"{BASE}/v1/auth/token", json={"client_id": creds["client_id"], "client_secret": creds["client_secret"]}, timeout=5)
    assert r.status_code == 200
    token = r.json()["access_token"]
    print(f"✓ Get token OK")

    # Get secret with token
    r = httpx.get(f"{BASE}/v1/secrets/api_key", headers={"Authorization": f"Bearer {token}"}, timeout=5)
    assert r.status_code == 200
    assert r.json()["value"] == "sk-test-123"
    print(f"✓ Token auth get secret OK")

    # Lock
    r = httpx.post(f"{BASE}/v1/lock", timeout=5)
    assert r.status_code == 200
    print(f"✓ Lock OK")

    # Locked operation should fail
    r = httpx.get(f"{BASE}/v1/secrets", timeout=5)
    assert r.status_code == 423
    print(f"✓ Locked operations blocked (423)")

    print("\n" + "="*40)
    print("ALL INTEGRATION TESTS PASS ✓")
    print("="*40)

finally:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=3)
    except:
        proc.kill()
        proc.wait()
    shutil.rmtree(HOME, ignore_errors=True)
