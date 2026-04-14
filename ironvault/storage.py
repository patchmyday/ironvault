"""SQLite storage backend for IronVault."""
import sqlite3
import logging
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

logger = logging.getLogger("ironvault.storage")

DB_PATH = Path.home() / ".ironvault" / "secrets.db"


def get_db_path() -> Path:
    return DB_PATH


@contextmanager
def get_connection(db_path: Path | None = None):
    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None):
    """Create all tables."""
    with get_connection(db_path) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS vault_config (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS secrets (
                name TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                tags TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                client_secret_hash TEXT NOT NULL,
                app_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS client_acls (
                client_id TEXT NOT NULL,
                secret_name TEXT NOT NULL,
                PRIMARY KEY (client_id, secret_name),
                FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                client_id TEXT,
                action TEXT NOT NULL,
                resource TEXT,
                detail TEXT
            );
        """)
    logger.info("Database initialized")


def set_config(key: str, value: bytes, db_path: Path | None = None):
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES (?, ?)",
            (key, value),
        )


def get_config(key: str, db_path: Path | None = None) -> bytes | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT value FROM vault_config WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None


def store_secret(name: str, nonce: bytes, ciphertext: bytes, tags: str | None = None):
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        existing = conn.execute("SELECT name FROM secrets WHERE name = ?", (name,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE secrets SET nonce=?, ciphertext=?, tags=?, updated_at=? WHERE name=?",
                (nonce, ciphertext, tags, now, name),
            )
        else:
            conn.execute(
                "INSERT INTO secrets (name, nonce, ciphertext, tags, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                (name, nonce, ciphertext, tags, now, now),
            )


def get_secret(name: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None


def list_secrets() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT name, tags, created_at, updated_at FROM secrets ORDER BY name").fetchall()
        return [dict(r) for r in rows]


def delete_secret(name: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM secrets WHERE name = ?", (name,))
        return cur.rowcount > 0


def count_secrets() -> int:
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) as cnt FROM secrets").fetchone()
        return row["cnt"]


def get_all_secrets_raw() -> list[dict]:
    """Get all secrets with encrypted data (for backup)."""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM secrets").fetchall()
        return [dict(r) for r in rows]


# Client operations
def store_client(client_id: str, client_secret_hash: str, app_name: str):
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO clients (client_id, client_secret_hash, app_name, created_at) VALUES (?,?,?,?)",
            (client_id, client_secret_hash, app_name, now),
        )


def get_client(client_id: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
        return dict(row) if row else None


def list_clients() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("SELECT client_id, app_name, created_at FROM clients ORDER BY app_name").fetchall()
        return [dict(r) for r in rows]


def set_client_acl(client_id: str, allowed_secrets: list[str]):
    with get_connection() as conn:
        conn.execute("DELETE FROM client_acls WHERE client_id = ?", (client_id,))
        for secret_name in allowed_secrets:
            conn.execute(
                "INSERT INTO client_acls (client_id, secret_name) VALUES (?, ?)",
                (client_id, secret_name),
            )


def get_client_acl(client_id: str) -> list[str]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT secret_name FROM client_acls WHERE client_id = ?", (client_id,)
        ).fetchall()
        return [r["secret_name"] for r in rows]


def check_client_access(client_id: str, secret_name: str) -> bool:
    """Check if client has access. Empty ACL = access all."""
    acl = get_client_acl(client_id)
    if not acl:
        return True  # No ACL = unrestricted
    return secret_name in acl
