```
 ___                  __     __          _ _
|_ _|_ __ ___  _ __  \ \   / /_ _ _   _| | |_
 | || '__/ _ \| '_ \  \ \ / / _` | | | | | __|
 | || | | (_) | | | |  \ V / (_| | |_| | | |_
|___|_|  \___/|_| |_|   \_/ \__,_|\__,_|_|\__|
```

# IronVault — Local Secrets Manager

**Your API keys deserve a vault, not a `.env` file.**

`AES-256-GCM` · `Argon2id` · `JWT Auth` · `FastAPI` · `SQLite` · `Zero-Trust Local`

---

## Why IronVault?

Every developer has done it:

```
# .env
ANTHROPIC_API_KEY=sk-ant-api03-REAL_KEY_HERE
OPENAI_API_KEY=sk-REAL_KEY_HERE
STRIPE_SECRET=sk_live_REAL_KEY_HERE
```

Then one day:

- ❌ You `git add .` and push `.env` to GitHub
- ❌ Keys sit in plaintext on disk — any process can read them
- ❌ `git log -p` reveals every key you ever rotated
- ❌ Teammates share keys over Slack in plaintext
- ❌ Your CI pipeline logs leak environment variables

**IronVault** is a local-first, zero-dependency-on-cloud secrets manager that:

- Encrypts every secret with **AES-256-GCM** (authenticated encryption)
- Derives master keys with **Argon2id** (memory-hard, GPU-resistant)
- Issues **short-lived JWT tokens** (5 min TTL) for application access
- Stores everything in a local **SQLite** database — no cloud, no SaaS, no trust required
- **Auto-locks** after idle timeout — secrets wiped from memory
- Provides a **REST API** so any language/tool can fetch secrets at runtime

---

## Features

🔐 **AES-256-GCM Encryption** — Authenticated encryption with unique nonces per secret
🧂 **Argon2id Key Derivation** — 64MB memory-hard KDF (3 iterations, 4 parallelism)
🔑 **Keyfile Support** — Optional 256-bit keyfile for two-factor vault unlock
📱 **TOTP 2FA** — Time-based one-time passwords for vault unlock
🎫 **JWT Client Auth** — Register apps, issue short-lived tokens (5 min TTL)
🛡️ **ACL Per Secret** — Fine-grained access control per client per secret
⏰ **Auto-Lock** — Vault auto-locks after 30 min idle, zeroes key from memory
📋 **Audit Log** — Every action logged with timestamps and client IDs
💾 **Encrypted Backups** — Export/restore with separate backup passphrase
🏷️ **Secret Tagging** — Organize secrets with tags
🖥️ **CLI + REST API** — Full CLI tool and HTTP API for any integration
🐍 **Python Client** — Native client library for Python applications
📦 **Zero Cloud** — Everything local. No accounts, no subscriptions, no trust

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   CLIENT LAYER                       │
│                                                      │
│   ┌──────────┐  ┌──────────────┐  ┌──────────────┐  │
│   │  CLI     │  │ Python Client│  │  curl / HTTP │  │
│   │  Tool    │  │  Library     │  │  Any Language │  │
│   └────┬─────┘  └──────┬───────┘  └──────┬───────┘  │
│        │               │                 │           │
└────────┼───────────────┼─────────────────┼───────────┘
         │               │                 │
         ▼               ▼                 ▼
   ┌─────────────────────────────────────────────┐
   │           HTTP REST API (port 9999)          │
   │           JWT Bearer Authentication          │
   └──────────────────┬──────────────────────────┘
                      │
   ┌──────────────────▼──────────────────────────┐
   │              FastAPI Server                   │
   │                                               │
   │  ┌─────────┐ ┌────────┐ ┌────────┐ ┌──────┐ │
   │  │ Secrets │ │  Auth  │ │ Audit  │ │Backup│ │
   │  │ CRUD    │ │ JWT+ACL│ │ Logger │ │Export│ │
   │  └────┬────┘ └───┬────┘ └───┬────┘ └──┬───┘ │
   │       │          │          │          │      │
   └───────┼──────────┼──────────┼──────────┼──────┘
           │          │          │          │
   ┌───────▼──────────▼──────────▼──────────▼──────┐
   │              Crypto Engine                     │
   │                                                │
   │  Argon2id ──► Master Key ──► AES-256-GCM      │
   │  (KDF)        (in-memory)    (encrypt/decrypt) │
   │                                                │
   │  HKDF-SHA256 (keyfile combine)                 │
   │  Memory zeroing on lock                        │
   └───────────────────┬──────────────────────────┘
                       │
   ┌───────────────────▼──────────────────────────┐
   │              SQLite Storage                    │
   │                                                │
   │  secrets: name, nonce, ciphertext, tags, ts    │
   │  clients: id, secret_hash, app_name, acl       │
   │  config:  salt, verify_token, totp_secret      │
   │  audit:   timestamp, action, resource, detail  │
   └────────────────────────────────────────────────┘
```

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/patchmyday/ironvault.git
cd ironvault
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Or install in development mode:

```bash
pip install -e .
```

### 2. Start the Server

```bash
# Terminal 1: Start IronVault server
python -m ironvault.server
```

You should see:

```
INFO:     IronVault server started
INFO:     Uvicorn running on http://127.0.0.1:9999
```

### 3. Initialize the Vault

```bash
# Terminal 2: Initialize with a master passphrase
python cli.py init
```

```
Set master passphrase: ********
Confirm passphrase: ********
Vault initialized!
```

Optional: Enable TOTP 2FA and/or keyfile:

```bash
python cli.py init --totp --keyfile
```

### 4. Unlock the Vault

```bash
python cli.py unlock
```

```
Master passphrase: ********
Vault unlocked
```

### 5. Store a Secret

```bash
# Interactive (passphrase-style, hidden input):
python cli.py store ANTHROPIC_API_KEY

# Or inline:
python cli.py store ANTHROPIC_API_KEY --value "sk-ant-api03-xxxx"

# With tags:
python cli.py store OPENAI_API_KEY --value "sk-xxxx" --tags "ai,production"
```

### 6. Retrieve a Secret

First, register a client app and get a JWT token:

```bash
# Register an app
python cli.py register hermes-agent
```

```
Client ID:     iv_a1b2c3d4e5f6a1b2c3d4
Client Secret: 7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f
```

```bash
# Get a JWT token (valid 5 minutes)
python cli.py token iv_a1b2c3d4e5f6a1b2c3d4 7f8e9d...
```

```
eyJhbGciOiJIUzI1NiIs...
```

```bash
# Retrieve secret using the token
python cli.py get ANTHROPIC_API_KEY --token eyJhbGciOiJIUzI1NiIs...

# Raw value only (great for scripting):
python cli.py get ANTHROPIC_API_KEY --token eyJ... --raw
```

### 7. List All Secrets

```bash
python cli.py list
```

```
  ANTHROPIC_API_KEY [ai,production]
  OPENAI_API_KEY [ai]
  STRIPE_SECRET [payments]
```

---

## Python Client Library

Use the IronVault client library to fetch secrets directly from Python:

```python
from ironvault.client import IronVaultClient

# Initialize client with credentials
vault = IronVaultClient(
    base_url="http://127.0.0.1:9999",
    client_id="iv_a1b2c3d4e5f6a1b2c3d4",
    client_secret="7f8e9d0c1b2a..."
)

# Fetch a secret
api_key = vault.get_secret("ANTHROPIC_API_KEY")
print(api_key)  # sk-ant-api03-xxxx

# List all available secrets
secrets = vault.list_secrets()
for s in secrets:
    print(f"{s['name']} [{s.get('tags', '')}]")

# Use in your application
import anthropic
client = anthropic.Anthropic(api_key=vault.get_secret("ANTHROPIC_API_KEY"))
```

### Client with Auto-Retry and Caching

```python
vault = IronVaultClient(
    base_url="http://127.0.0.1:9999",
    client_id="iv_...",
    client_secret="..."
)

# Token auto-refreshes when expired (5 min TTL)
# Multiple calls reuse the cached token
key1 = vault.get_secret("SECRET_A")
key2 = vault.get_secret("SECRET_B")  # Same token, no re-auth
```

---

## CLI Reference

| Command | Description | Example |
|---------|-------------|---------|
| `init` | Initialize a new vault | `python cli.py init --totp --keyfile` |
| `unlock` | Unlock the vault | `python cli.py unlock --keyfile ~/.ironvault/keyfile.bin` |
| `lock` | Lock the vault (zeroes key) | `python cli.py lock` |
| `status` | Show vault status | `python cli.py status` |
| `store` | Store a secret | `python cli.py store MY_KEY --value "secret" --tags "prod"` |
| `get` | Retrieve a secret | `python cli.py get MY_KEY --token eyJ... --raw` |
| `list` | List all secret names | `python cli.py list` |
| `delete` | Delete a secret | `python cli.py delete MY_KEY` |
| `register` | Register a client app | `python cli.py register my-app` |
| `token` | Get a JWT token | `python cli.py token <client_id> <client_secret>` |
| `backup` | Export encrypted backup | `python cli.py backup --output backup.enc` |
| `restore` | Restore from backup | `python cli.py restore backup.enc` |
| `audit` | View audit log | `python cli.py audit --limit 20` |

---

## API Reference

All endpoints run on `http://127.0.0.1:9999`. The vault must be unlocked for most operations.

### Initialize Vault

```bash
curl -X POST http://127.0.0.1:9999/init \
  -H "Content-Type: application/json" \
  -d '{"passphrase": "my-strong-passphrase", "enable_totp": false, "generate_keyfile": false}'
```

### Unlock Vault

```bash
curl -X POST http://127.0.0.1:9999/unlock \
  -H "Content-Type: application/json" \
  -d '{"passphrase": "my-strong-passphrase"}'
```

### Lock Vault

```bash
curl -X POST http://127.0.0.1:9999/lock
```

### Check Status

```bash
curl http://127.0.0.1:9999/status
```

```json
{
  "locked": false,
  "uptime_seconds": 3421.5,
  "secret_count": 12,
  "totp_enabled": false,
  "keyfile_enabled": false,
  "idle_timeout_minutes": 30
}
```

### Store a Secret

```bash
curl -X POST http://127.0.0.1:9999/secrets \
  -H "Content-Type: application/json" \
  -d '{"name": "ANTHROPIC_API_KEY", "value": "sk-ant-api03-xxxx", "tags": "ai,prod"}'
```

### List Secrets

```bash
curl http://127.0.0.1:9999/secrets
```

### Get a Secret (requires JWT)

```bash
# Step 1: Register a client
curl -X POST http://127.0.0.1:9999/auth/register \
  -H "Content-Type: application/json" \
  -d '{"app_name": "my-app"}'

# Step 2: Get a token
curl -X POST http://127.0.0.1:9999/auth/token \
  -H "Content-Type: application/json" \
  -d '{"client_id": "iv_xxxx", "client_secret": "yyyy"}'

# Step 3: Fetch the secret
curl http://127.0.0.1:9999/secrets/ANTHROPIC_API_KEY \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..."
```

### Delete a Secret

```bash
curl -X DELETE http://127.0.0.1:9999/secrets/ANTHROPIC_API_KEY
```

### Update Client ACL

```bash
curl -X PUT http://127.0.0.1:9999/auth/clients/iv_xxxx/acl \
  -H "Content-Type: application/json" \
  -d '{"allowed_secrets": ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]}'
```

### Export Backup

```bash
curl -X POST http://127.0.0.1:9999/backup/export \
  -H "Content-Type: application/json" \
  -d '{"passphrase": "backup-passphrase", "data": ""}'
```

### Restore Backup

```bash
curl -X POST http://127.0.0.1:9999/backup/restore \
  -H "Content-Type: application/json" \
  -d '{"passphrase": "backup-passphrase", "data": "<encrypted_backup_data>"}'
```

### View Audit Log

```bash
curl "http://127.0.0.1:9999/audit?limit=50&offset=0"
```

---

## Hermes Agent Integration

IronVault was built to replace `.env` files in AI agent workflows. Here's how to wire it into [Hermes Agent](https://github.com/NousResearch/hermes-agent):

### Step 1: Store Your AI Provider Keys

```bash
# Start and unlock IronVault
python -m ironvault.server &
python cli.py init
python cli.py unlock

# Store all your keys
python cli.py store ANTHROPIC_API_KEY --value "sk-ant-api03-xxxx"
python cli.py store OPENAI_API_KEY --value "sk-xxxx"
python cli.py store GOOGLE_API_KEY --value "AIza-xxxx"

# Register Hermes as a client
python cli.py register hermes-agent
# Save the client_id and client_secret output
```

### Step 2: Create a Vault-Backed Config Loader

```python
# hermes_vault_config.py
"""Load Hermes Agent config from IronVault instead of .env files."""

from ironvault.client import IronVaultClient

class HermesVaultConfig:
    """Replaces dotenv-based configuration with IronVault."""

    def __init__(self, client_id: str, client_secret: str,
                 base_url: str = "http://127.0.0.1:9999"):
        self.vault = IronVaultClient(
            base_url=base_url,
            client_id=client_id,
            client_secret=client_secret,
        )
        self._cache = {}

    def get(self, key: str) -> str:
        """Fetch a secret from vault (cached per session)."""
        if key not in self._cache:
            self._cache[key] = self.vault.get_secret(key)
        return self._cache[key]

    @property
    def anthropic_key(self) -> str:
        return self.get("ANTHROPIC_API_KEY")

    @property
    def openai_key(self) -> str:
        return self.get("OPENAI_API_KEY")


# Usage in Hermes startup:
config = HermesVaultConfig(
    client_id="iv_a1b2c3d4e5f6a1b2c3d4",
    client_secret="7f8e9d0c1b2a3f4e5d6c7b8a...",
)

# Now use vault-backed secrets everywhere
import anthropic
client = anthropic.Anthropic(api_key=config.anthropic_key)
```

### Step 3: Replace .env References

Before (insecure):
```python
import os
api_key = os.environ["ANTHROPIC_API_KEY"]  # from .env file
```

After (IronVault):
```python
api_key = vault.get_secret("ANTHROPIC_API_KEY")  # from encrypted vault
```

### Benefits for AI Agents

- **No `.env` files** — Nothing to accidentally commit
- **Audit trail** — See which agent accessed which key and when
- **Key rotation** — Update a key in the vault, all agents pick it up
- **Scoped access** — Each agent only sees the keys it needs (ACL)
- **Auto-expiring tokens** — JWT tokens expire in 5 minutes

---

## Security Model

### Encryption: AES-256-GCM

Every secret is encrypted with **AES-256-GCM** (Galois/Counter Mode):

- **256-bit key** derived from master passphrase
- **96-bit random nonce** per secret (never reused)
- **Authenticated encryption** — tampering is detected and rejected
- Ciphertext stored as raw bytes in SQLite

### Key Derivation: Argon2id

The master key is derived using **Argon2id** — the winner of the Password Hashing Competition:

| Parameter | Value |
|-----------|-------|
| Algorithm | Argon2id (hybrid side-channel resistant) |
| Memory | 64 MB |
| Iterations | 3 |
| Parallelism | 4 threads |
| Output | 256-bit key |
| Salt | 256-bit random (stored in DB) |

This makes brute-force attacks extremely expensive — each guess requires 64MB of memory and significant CPU time.

### Optional Keyfile (Two-Factor)

When a keyfile is enabled:

1. Argon2id derives an **intermediate key** from the passphrase
2. The keyfile (256-bit random) is combined with the intermediate key
3. **HKDF-SHA256** produces the final master key

An attacker needs both the passphrase AND the keyfile to decrypt.

### JWT Authentication

Client applications authenticate via short-lived JWTs:

| Property | Value |
|----------|-------|
| Algorithm | HS256 |
| TTL | 5 minutes |
| Secret | 256-bit random (generated at startup) |
| Claims | `sub` (client_id), `app` (name), `iat`, `exp` |

### Auto-Lock

The vault automatically locks after **30 minutes** of inactivity:

- Master key is **zeroed in memory** (`bytearray` overwrite)
- All subsequent requests return `423 Locked`
- Requires re-authentication to unlock

### Access Control Lists (ACL)

Each registered client can be restricted to specific secrets:

```bash
# Client "hermes" can only read these two secrets:
curl -X PUT http://127.0.0.1:9999/auth/clients/iv_xxxx/acl \
  -d '{"allowed_secrets": ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]}'
```

### Threat Model

| Threat | Mitigation |
|--------|------------|
| `.env` in git history | Secrets never touch the filesystem in plaintext |
| Process memory dump | Auto-lock zeroes master key after idle timeout |
| Brute-force passphrase | Argon2id makes each attempt cost 64MB + CPU |
| Stolen database file | AES-256-GCM — useless without the passphrase |
| Network sniffing | Binds to 127.0.0.1 only — no network exposure |
| Stolen JWT token | 5-minute TTL — short window of exposure |
| Unauthorized secret access | Per-client ACLs restrict which secrets are visible |

---

## Systemd Service

Run IronVault as a background daemon that starts on boot:

### 1. Create the Service File

```ini
# /etc/systemd/system/ironvault.service
[Unit]
Description=IronVault Secrets Manager
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/ironvault
ExecStart=/root/ironvault/venv/bin/python -m ironvault.server
Restart=on-failure
RestartSec=5
Environment=PYTHONUNBUFFERED=1

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=false
ReadWritePaths=/root/ironvault /root/.ironvault

[Install]
WantedBy=multi-user.target
```

### 2. Enable and Start

```bash
sudo systemctl daemon-reload
sudo systemctl enable ironvault
sudo systemctl start ironvault
sudo systemctl status ironvault
```

### 3. View Logs

```bash
sudo journalctl -u ironvault -f
```

### 4. Unlock After Restart

The vault starts locked after every restart (by design). Unlock it:

```bash
python cli.py unlock
```

> **Note:** The vault intentionally requires manual unlock after restart.
> The master key is never persisted — it exists only in memory while unlocked.
> This is a security feature, not a bug.

---

## Project Structure

```
ironvault/
├── cli.py                  # CLI tool (argparse + httpx)
├── ironvault/
│   ├── __init__.py
│   ├── server.py           # FastAPI application + endpoints
│   ├── crypto.py           # AES-256-GCM, Argon2id, HKDF
│   ├── storage.py          # SQLite persistence layer
│   ├── auth.py             # JWT issuance, client auth, ACL
│   ├── audit.py            # Audit logging
│   ├── backup.py           # Encrypted export/restore
│   ├── models.py           # Pydantic request/response models
│   └── client.py           # Python client library
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Requirements

- Python 3.11+
- Dependencies: `fastapi`, `uvicorn`, `cryptography`, `argon2-cffi`, `PyJWT`, `pyotp`, `httpx`, `pydantic`

---

## License

MIT License

Copyright (c) 2025 Jason Zhang

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---

<p align="center">
  <b>Stop storing secrets in plaintext. Start using IronVault.</b>
</p>
