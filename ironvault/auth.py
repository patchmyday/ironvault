"""Client authentication, JWT, and ACL management for IronVault."""
import os
import secrets
import hashlib
import logging
from datetime import datetime, timezone, timedelta
import jwt
from ironvault import storage

logger = logging.getLogger("ironvault.auth")

JWT_ALGORITHM = "HS256"
JWT_TTL_MINUTES = 5


def _get_jwt_secret() -> str:
    """Get JWT secret from vault_config storage. Generate if missing."""
    raw = storage.get_config("jwt_secret")
    if raw:
        return raw.decode()
    # Fallback: generate and store one (for backwards compat)
    secret = secrets.token_hex(32)
    storage.set_config("jwt_secret", secret.encode())
    return secret


def hash_client_secret(client_secret: str) -> str:
    return hashlib.sha256(client_secret.encode()).hexdigest()


def register_client(app_name: str) -> tuple[str, str]:
    """Register a new client. Returns (client_id, client_secret)."""
    client_id = f"iv_{secrets.token_hex(12)}"
    client_secret = secrets.token_hex(32)
    secret_hash = hash_client_secret(client_secret)
    storage.store_client(client_id, secret_hash, app_name)
    logger.info(f"Registered client '{app_name}' with id {client_id}")
    return client_id, client_secret


def authenticate_client(client_id: str, client_secret: str) -> dict | None:
    """Verify client credentials. Returns client dict or None."""
    client = storage.get_client(client_id)
    if not client:
        return None
    expected_hash = client["client_secret_hash"]
    actual_hash = hash_client_secret(client_secret)
    if not secrets.compare_digest(expected_hash, actual_hash):
        return None
    return client


def issue_token(client_id: str, app_name: str) -> str:
    """Issue a short-lived JWT."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": client_id,
        "app": app_name,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_TTL_MINUTES),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)


def verify_token(token: str) -> dict | None:
    """Verify and decode JWT. Returns payload or None."""
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        logger.warning("Token expired")
        return None
    except jwt.InvalidTokenError as e:
        logger.warning(f"Invalid token: {e}")
        return None


def check_access(client_id: str, secret_name: str) -> bool:
    """Check if client can access a specific secret."""
    return storage.check_client_access(client_id, secret_name)
