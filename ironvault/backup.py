"""Encrypted backup and restore for IronVault."""
import json
import base64
import logging
from ironvault import storage, crypto

logger = logging.getLogger("ironvault.backup")


def export_backup(master_key: bytes, passphrase: str) -> str:
    """Export all secrets as an encrypted backup. Returns base64-encoded blob."""
    secrets_raw = storage.get_all_secrets_raw()
    # Serialize: convert bytes to base64 strings
    serializable = []
    for s in secrets_raw:
        serializable.append({
            "name": s["name"],
            "nonce": base64.b64encode(s["nonce"]).decode(),
            "ciphertext": base64.b64encode(s["ciphertext"]).decode(),
            "tags": s["tags"],
            "created_at": s["created_at"],
            "updated_at": s["updated_at"],
        })
    payload = json.dumps(serializable)
    # Encrypt the backup with a fresh key derived from the passphrase
    salt = crypto.generate_salt()
    backup_key = crypto.derive_intermediate_key(passphrase, salt)
    nonce, ciphertext = crypto.encrypt_secret(payload, backup_key)
    # Pack: salt + nonce + ciphertext
    packed = salt + nonce + ciphertext
    return base64.b64encode(packed).decode()


def restore_backup(backup_data: str, passphrase: str) -> int:
    """Restore secrets from encrypted backup. Returns count of restored secrets."""
    packed = base64.b64decode(backup_data)
    salt = packed[:32]
    nonce = packed[32:44]
    ciphertext = packed[44:]
    backup_key = crypto.derive_intermediate_key(passphrase, salt)
    payload_str = crypto.decrypt_secret(nonce, ciphertext, backup_key)
    secrets_list = json.loads(payload_str)
    count = 0
    for s in secrets_list:
        nonce_bytes = base64.b64decode(s["nonce"])
        ciphertext_bytes = base64.b64decode(s["ciphertext"])
        storage.store_secret(s["name"], nonce_bytes, ciphertext_bytes, s.get("tags"))
        count += 1
    logger.info(f"Restored {count} secrets from backup")
    return count
