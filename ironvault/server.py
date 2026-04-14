"""IronVault FastAPI Server."""
import secrets as _secrets
import time
import logging
import traceback
from pathlib import Path
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from typing import Optional

import pyotp
from fastapi import FastAPI, HTTPException, Depends, Header, Query, APIRouter
from fastapi.responses import JSONResponse

from ironvault import crypto, storage, auth, audit, backup
from ironvault.models import (
    InitRequest, UnlockRequest, SecretCreate, SecretResponse, SecretListItem,
    ClientRegister, ClientTokenRequest, ACLUpdate, StatusResponse,
    BackupRestoreRequest, InitResponse,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("ironvault.server")


# ── Vault State (in-memory) ──────────────────────────────────────────────────
class VaultState:
    def __init__(self):
        self.master_key: bytearray | None = None
        self.salt: bytes | None = None
        self.locked: bool = True
        self.start_time: float = time.time()
        self.last_activity: float = time.time()
        self.idle_timeout: int = 1800  # 30 min default
        self.totp_enabled: bool = False
        self.keyfile_enabled: bool = False
        self.initialized: bool = False

    def unlock(self, key: bytes):
        self.master_key = bytearray(key)
        self.locked = False
        self.last_activity = time.time()

    def lock(self):
        if self.master_key:
            crypto.zero_bytes(self.master_key)
        self.master_key = None
        self.locked = True

    def touch(self):
        self.last_activity = time.time()

    def check_idle(self):
        if not self.locked and (time.time() - self.last_activity) > self.idle_timeout:
            logger.info("Auto-locking vault due to idle timeout")
            self.lock()
            audit.log_event("auto_lock", detail="Idle timeout")


vault = VaultState()


# ── Lifespan ─────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    storage.init_db()
    # Check if already initialized
    salt = storage.get_config("salt")
    if salt:
        vault.salt = salt
        vault.initialized = True
        vault.totp_enabled = storage.get_config("totp_secret") is not None
        vault.keyfile_enabled = storage.get_config("keyfile_enabled") is not None
    logger.info("IronVault server started")
    yield
    vault.lock()
    logger.info("IronVault server stopped")


app = FastAPI(title="IronVault", version="1.0.0", lifespan=lifespan)


# ── Dependencies ─────────────────────────────────────────────────────────────
def require_unlocked():
    vault.check_idle()
    if vault.locked:
        raise HTTPException(status_code=423, detail="Vault is locked")
    vault.touch()
    return True


def require_initialized():
    if not vault.initialized:
        raise HTTPException(status_code=412, detail="Vault not initialized. POST /init first.")
    return True


def get_token_payload(authorization: str = Header(None)) -> dict | None:
    """Extract and verify JWT from Authorization header. Returns None if no header."""
    if not authorization:
        return None
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    token = authorization[7:]
    payload = auth.verify_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return payload


def require_token(authorization: str = Header(...)) -> dict:
    """Require a valid JWT token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    token = authorization[7:]
    payload = auth.verify_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return payload


# ── Health ────────────────────────────────────────────────────────────────────
@app.get("/health")
def health_check():
    return {"status": "ok"}


# ── Init Endpoint ────────────────────────────────────────────────────────────
@app.post("/init", response_model=InitResponse)
def init_vault(req: InitRequest):
    try:
        if vault.initialized:
            raise HTTPException(status_code=409, detail="Vault already initialized")

        salt = crypto.generate_salt()
        storage.set_config("salt", salt)
        vault.salt = salt

        # Generate and store JWT secret
        jwt_secret = _secrets.token_hex(32)
        storage.set_config("jwt_secret", jwt_secret.encode())

        # Derive and verify key works
        _key = crypto.derive_intermediate_key(req.passphrase, salt)

        # Store a verification token
        nonce, ct = crypto.encrypt_secret("ironvault-verify", crypto.derive_final_key(_key))
        storage.set_config("verify_nonce", nonce)
        storage.set_config("verify_ct", ct)

        response = {"message": "Vault initialized successfully"}

        if req.enable_totp:
            totp_secret = pyotp.random_base32()
            storage.set_config("totp_secret", totp_secret.encode())
            vault.totp_enabled = True
            totp_uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(name="ironvault", issuer_name="IronVault")
            response["totp_secret"] = totp_secret
            response["totp_uri"] = totp_uri

        if req.generate_keyfile:
            _kb, kf_path = crypto.generate_keyfile()
            storage.set_config("keyfile_enabled", b"1")
            vault.keyfile_enabled = True
            final_key = crypto.derive_final_key(_key, _kb)
            nonce2, ct2 = crypto.encrypt_secret("ironvault-verify", final_key)
            storage.set_config("verify_nonce", nonce2)
            storage.set_config("verify_ct", ct2)
            response["keyfile_path"] = kf_path

        vault.initialized = True
        audit.log_event("init", detail="Vault initialized")
        logger.info("Vault initialized")
        return response
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Init failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Init failed: {e}")


# ── Unlock / Lock ────────────────────────────────────────────────────────────
@app.post("/unlock")
def unlock_vault(req: UnlockRequest, _=Depends(require_initialized)):
    try:
        if not vault.locked:
            return {"message": "Vault is already unlocked"}

        # TOTP check
        if vault.totp_enabled:
            if not req.totp_code:
                raise HTTPException(status_code=400, detail="TOTP code required")
            totp_secret = storage.get_config("totp_secret").decode()
            totp = pyotp.TOTP(totp_secret)
            if not totp.verify(req.totp_code, valid_window=1):
                audit.log_event("unlock_failed", detail="Invalid TOTP code")
                raise HTTPException(status_code=401, detail="Invalid TOTP code")

        # Derive key
        intermediate = crypto.derive_intermediate_key(req.passphrase, vault.salt)

        keyfile_bytes = None
        if vault.keyfile_enabled:
            kf_path = req.keyfile_path or str(Path.home() / ".ironvault" / "keyfile.bin")
            try:
                keyfile_bytes = crypto.read_keyfile(kf_path)
            except Exception as e:
                raise HTTPException(status_code=400, detail=f"Keyfile error: {e}")

        final_key = crypto.derive_final_key(intermediate, keyfile_bytes)

        # Verify passphrase
        verify_nonce = storage.get_config("verify_nonce")
        verify_ct = storage.get_config("verify_ct")
        try:
            result = crypto.decrypt_secret(verify_nonce, verify_ct, final_key)
            if result != "ironvault-verify":
                raise ValueError()
        except Exception:
            audit.log_event("unlock_failed", detail="Invalid passphrase or keyfile")
            raise HTTPException(status_code=401, detail="Invalid passphrase or keyfile")

        vault.unlock(final_key)
        audit.log_event("unlock", detail="Vault unlocked")
        return {"message": "Vault unlocked"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unlock failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Unlock failed: {e}")


@app.post("/lock")
def lock_vault():
    try:
        vault.lock()
        audit.log_event("lock", detail="Vault locked")
        return {"message": "Vault locked"}
    except Exception as e:
        logger.error(f"Lock failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Lock failed: {e}")


# ── Status ───────────────────────────────────────────────────────────────────
@app.get("/status", response_model=StatusResponse)
def get_status():
    try:
        vault.check_idle()
        count = 0
        try:
            count = storage.count_secrets()
        except Exception:
            pass
        return StatusResponse(
            locked=vault.locked,
            uptime_seconds=round(time.time() - vault.start_time, 1),
            secret_count=count,
            totp_enabled=vault.totp_enabled,
            keyfile_enabled=vault.keyfile_enabled,
            idle_timeout_minutes=vault.idle_timeout // 60,
        )
    except Exception as e:
        logger.error(f"Status failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Status failed: {e}")


# ── Secrets ──────────────────────────────────────────────────────────────────
@app.post("/secrets", status_code=201)
def create_secret(req: SecretCreate, _u=Depends(require_unlocked)):
    try:
        nonce, ciphertext = crypto.encrypt_secret(req.value, bytes(vault.master_key))
        storage.store_secret(req.name, nonce, ciphertext, req.tags)
        audit.log_event("secret_store", resource=req.name)
        return {"message": f"Secret '{req.name}' stored"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Create secret failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to store secret: {e}")


@app.get("/secrets", response_model=list[SecretListItem])
def list_secrets_endpoint(_u=Depends(require_unlocked)):
    try:
        vault.touch()
        return storage.list_secrets()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"List secrets failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to list secrets: {e}")


@app.get("/secrets/{name}", response_model=SecretResponse)
def get_secret_endpoint(
    name: str,
    _u=Depends(require_unlocked),
    token_payload: dict | None = Depends(get_token_payload),
):
    try:
        # If a token is provided, check ACL; if no token, allow (admin/owner access)
        client_id = None
        if token_payload:
            client_id = token_payload.get("sub")
            if not auth.check_access(client_id, name):
                audit.log_event("access_denied", resource=name, client_id=client_id)
                raise HTTPException(status_code=403, detail="Access denied by ACL")

        secret = storage.get_secret(name)
        if not secret:
            raise HTTPException(status_code=404, detail="Secret not found")

        try:
            value = crypto.decrypt_secret(secret["nonce"], secret["ciphertext"], bytes(vault.master_key))
        except Exception:
            raise HTTPException(status_code=500, detail="Decryption failed")

        audit.log_event("secret_read", resource=name, client_id=client_id)
        return SecretResponse(
            name=secret["name"],
            value=value,
            tags=secret["tags"],
            created_at=secret["created_at"],
            updated_at=secret["updated_at"],
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get secret failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to get secret: {e}")


@app.delete("/secrets/{name}")
def delete_secret_endpoint(name: str, _u=Depends(require_unlocked)):
    try:
        if not storage.delete_secret(name):
            raise HTTPException(status_code=404, detail="Secret not found")
        audit.log_event("secret_delete", resource=name)
        return {"message": f"Secret '{name}' deleted"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete secret failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to delete secret: {e}")


# ── Auth ─────────────────────────────────────────────────────────────────────
@app.post("/auth/register")
def register_client(req: ClientRegister, _u=Depends(require_unlocked)):
    try:
        client_id, client_secret = auth.register_client(req.app_name)
        audit.log_event("client_register", resource=client_id, detail=req.app_name)
        return {"client_id": client_id, "client_secret": client_secret}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Register client failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to register client: {e}")


@app.post("/auth/token")
def get_token(req: ClientTokenRequest):
    try:
        client = auth.authenticate_client(req.client_id, req.client_secret)
        if not client:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = auth.issue_token(req.client_id, client["app_name"])
        audit.log_event("token_issued", client_id=req.client_id)
        return {"access_token": token, "token_type": "bearer", "expires_in": 300}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get token failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to issue token: {e}")


@app.get("/auth/clients")
def list_clients(_u=Depends(require_unlocked)):
    try:
        return storage.list_clients()
    except Exception as e:
        logger.error(f"List clients failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to list clients: {e}")


@app.put("/auth/clients/{client_id}/acl")
def update_acl(client_id: str, req: ACLUpdate, _u=Depends(require_unlocked)):
    try:
        client = storage.get_client(client_id)
        if not client:
            raise HTTPException(status_code=404, detail="Client not found")
        storage.set_client_acl(client_id, req.allowed_secrets)
        audit.log_event("acl_update", resource=client_id, detail=str(req.allowed_secrets))
        return {"message": "ACL updated", "allowed_secrets": req.allowed_secrets}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update ACL failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to update ACL: {e}")


# ── Backup ───────────────────────────────────────────────────────────────────
@app.post("/backup/export")
def backup_export(req: BackupRestoreRequest, _u=Depends(require_unlocked)):
    try:
        data = backup.export_backup(bytes(vault.master_key), req.passphrase)
    except Exception as e:
        logger.error(f"Export failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Export failed: {e}")
    audit.log_event("backup_export")
    return {"data": data}


@app.post("/backup/restore")
def backup_restore(req: BackupRestoreRequest, _u=Depends(require_unlocked)):
    try:
        count = backup.restore_backup(req.data, req.passphrase)
    except Exception as e:
        logger.error(f"Restore failed: {traceback.format_exc()}")
        raise HTTPException(status_code=400, detail=f"Restore failed: {e}")
    audit.log_event("backup_restore", detail=f"Restored {count} secrets")
    return {"message": f"Restored {count} secrets"}


# ── Audit ────────────────────────────────────────────────────────────────────
@app.get("/audit")
def get_audit_log(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
    try:
        return audit.get_audit_log(limit=limit, offset=offset)
    except Exception as e:
        logger.error(f"Audit log failed: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Failed to get audit log: {e}")


# ── V1 Router (duplicate all routes under /v1/) ─────────────────────────────
v1 = APIRouter(prefix="/v1")

@v1.get("/health")
def v1_health():
    return health_check()

@v1.post("/init", response_model=InitResponse)
def v1_init(req: InitRequest):
    return init_vault(req)

@v1.post("/unlock")
def v1_unlock(req: UnlockRequest, _=Depends(require_initialized)):
    return unlock_vault(req, _)

@v1.post("/lock")
def v1_lock():
    return lock_vault()

@v1.get("/status", response_model=StatusResponse)
def v1_status():
    return get_status()

@v1.post("/secrets", status_code=201)
def v1_create_secret(req: SecretCreate, _u=Depends(require_unlocked)):
    return create_secret(req, _u)

@v1.get("/secrets", response_model=list[SecretListItem])
def v1_list_secrets(_u=Depends(require_unlocked)):
    return list_secrets_endpoint(_u)

@v1.get("/secrets/{name}", response_model=SecretResponse)
def v1_get_secret(name: str, _u=Depends(require_unlocked), token_payload: dict | None = Depends(get_token_payload)):
    return get_secret_endpoint(name, _u, token_payload)

@v1.delete("/secrets/{name}")
def v1_delete_secret(name: str, _u=Depends(require_unlocked)):
    return delete_secret_endpoint(name, _u)

@v1.post("/auth/register")
def v1_register(req: ClientRegister, _u=Depends(require_unlocked)):
    return register_client(req, _u)

@v1.post("/auth/token")
def v1_token(req: ClientTokenRequest):
    return get_token(req)

@v1.get("/auth/clients")
def v1_clients(_u=Depends(require_unlocked)):
    return list_clients(_u)

@v1.put("/auth/clients/{client_id}/acl")
def v1_acl(client_id: str, req: ACLUpdate, _u=Depends(require_unlocked)):
    return update_acl(client_id, req, _u)

@v1.post("/backup/export")
def v1_backup_export(req: BackupRestoreRequest, _u=Depends(require_unlocked)):
    return backup_export(req, _u)

@v1.post("/backup/restore")
def v1_backup_restore(req: BackupRestoreRequest, _u=Depends(require_unlocked)):
    return backup_restore(req, _u)

@v1.get("/audit")
def v1_audit(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
    return get_audit_log(limit, offset)

app.include_router(v1)


# ── Main ─────────────────────────────────────────────────────────────────────
def main():
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=9999, log_level="info")


if __name__ == "__main__":
    main()
