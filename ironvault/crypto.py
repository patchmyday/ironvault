"""Cryptographic operations for IronVault."""
import os
import secrets
import logging
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from argon2.low_level import hash_secret_raw, Type

logger = logging.getLogger("ironvault.crypto")

SALT_SIZE = 32
NONCE_SIZE = 12
KEY_SIZE = 32  # 256 bits
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MB
ARGON2_PARALLELISM = 4


def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def generate_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)


def derive_intermediate_key(passphrase: str, salt: bytes) -> bytes:
    """Derive intermediate key from passphrase using Argon2id."""
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def derive_final_key(intermediate_key: bytes, keyfile_bytes: bytes | None = None) -> bytes:
    """If keyfile present, combine via HKDF. Otherwise return intermediate key."""
    if keyfile_bytes is None:
        return intermediate_key
    combined = intermediate_key + keyfile_bytes
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=b"ironvault-master-key",
    )
    return hkdf.derive(combined)


def derive_master_key(passphrase: str, salt: bytes, keyfile_bytes: bytes | None = None) -> bytes:
    intermediate = derive_intermediate_key(passphrase, salt)
    return derive_final_key(intermediate, keyfile_bytes)


def encrypt_secret(plaintext: str, master_key: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM. Returns (nonce, ciphertext)."""
    nonce = generate_nonce()
    aesgcm = AESGCM(master_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce, ciphertext


def decrypt_secret(nonce: bytes, ciphertext: bytes, master_key: bytes) -> str:
    """Decrypt ciphertext with AES-256-GCM."""
    aesgcm = AESGCM(master_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def generate_keyfile(path: str | None = None) -> tuple[bytes, str]:
    """Generate a 256-bit random keyfile. Returns (key_bytes, file_path)."""
    key_bytes = secrets.token_bytes(32)
    if path is None:
        vault_dir = Path.home() / ".ironvault"
        vault_dir.mkdir(parents=True, exist_ok=True)
        path = str(vault_dir / "keyfile.bin")
    with open(path, "wb") as f:
        f.write(key_bytes)
    os.chmod(path, 0o600)
    logger.info(f"Keyfile generated at {path}")
    return key_bytes, path


def read_keyfile(path: str) -> bytes:
    """Read keyfile bytes."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != 32:
        raise ValueError("Invalid keyfile: expected 32 bytes")
    return data


def zero_bytes(data: bytearray):
    """Overwrite bytearray with zeros."""
    for i in range(len(data)):
        data[i] = 0
