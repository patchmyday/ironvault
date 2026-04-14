"""Audit logging for IronVault."""
import logging
from datetime import datetime, timezone
from ironvault.storage import get_connection

logger = logging.getLogger("ironvault.audit")


def log_event(action: str, resource: str | None = None, client_id: str | None = None, detail: str | None = None):
    """Log an audit event."""
    now = datetime.now(timezone.utc).isoformat()
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO audit_log (timestamp, client_id, action, resource, detail) VALUES (?,?,?,?,?)",
                (now, client_id, action, resource, detail),
            )
    except Exception as e:
        logger.error(f"Failed to write audit log: {e}")


def get_audit_log(limit: int = 100, offset: int = 0) -> list[dict]:
    """Retrieve audit log entries."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return [dict(r) for r in rows]
