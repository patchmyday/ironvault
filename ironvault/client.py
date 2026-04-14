"""IronVault Python Client Library.

Usage:
    from ironvault.client import IronVaultClient

    client = IronVaultClient(base_url="http://127.0.0.1:9999")
    client.init_vault("my-passphrase")
    client.unlock("my-passphrase")
    client.store_secret("api_key", "sk-12345", tags="prod")
    secret = client.get_secret("api_key")
    client.lock()
"""
import httpx
from typing import Optional


class IronVaultError(Exception):
    """Base exception for IronVault client errors."""
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


class IronVaultClient:
    """HTTP client for the IronVault secrets manager API."""

    def __init__(self, base_url: str = "http://127.0.0.1:9999", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._client_id: Optional[str] = None
        self._client_secret: Optional[str] = None
        self._token: Optional[str] = None
        self._app_name: Optional[str] = None

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _handle_response(self, resp: httpx.Response) -> dict:
        """Check response and return JSON or raise."""
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise IronVaultError(resp.status_code, detail)
        try:
            return resp.json()
        except Exception:
            return {"status_code": resp.status_code}

    def _headers(self, with_token: bool = False) -> dict:
        headers = {}
        if with_token and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    # ── Vault Lifecycle ──────────────────────────────────────────────────

    def health(self) -> dict:
        """Check server health."""
        resp = httpx.get(self._url("/health"), timeout=self.timeout)
        return self._handle_response(resp)

    def init_vault(self, passphrase: str, enable_totp: bool = False, generate_keyfile: bool = False) -> dict:
        """Initialize the vault with a master passphrase."""
        resp = httpx.post(
            self._url("/init"),
            json={"passphrase": passphrase, "enable_totp": enable_totp, "generate_keyfile": generate_keyfile},
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    def unlock(self, passphrase: str, totp_code: Optional[str] = None, keyfile_path: Optional[str] = None) -> dict:
        """Unlock the vault."""
        payload = {"passphrase": passphrase}
        if totp_code:
            payload["totp_code"] = totp_code
        if keyfile_path:
            payload["keyfile_path"] = keyfile_path
        resp = httpx.post(self._url("/unlock"), json=payload, timeout=self.timeout)
        return self._handle_response(resp)

    def lock(self) -> dict:
        """Lock the vault."""
        resp = httpx.post(self._url("/lock"), timeout=self.timeout)
        return self._handle_response(resp)

    def status(self) -> dict:
        """Get vault status."""
        resp = httpx.get(self._url("/status"), timeout=self.timeout)
        return self._handle_response(resp)

    # ── Secrets CRUD ─────────────────────────────────────────────────────

    def store_secret(self, name: str, value: str, tags: Optional[str] = None) -> dict:
        """Store or update a secret."""
        payload = {"name": name, "value": value}
        if tags:
            payload["tags"] = tags
        resp = httpx.post(self._url("/secrets"), json=payload, timeout=self.timeout)
        return self._handle_response(resp)

    def get_secret(self, name: str, use_token: bool = False) -> dict:
        """Get a secret by name. If use_token=True, sends JWT in Authorization header."""
        resp = httpx.get(
            self._url(f"/secrets/{name}"),
            headers=self._headers(with_token=use_token),
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    def list_secrets(self) -> list:
        """List all secrets (names and metadata)."""
        resp = httpx.get(self._url("/secrets"), timeout=self.timeout)
        return self._handle_response(resp)

    def delete_secret(self, name: str) -> dict:
        """Delete a secret by name."""
        resp = httpx.delete(self._url(f"/secrets/{name}"), timeout=self.timeout)
        return self._handle_response(resp)

    # ── Client Auth ──────────────────────────────────────────────────────

    def register_client(self, app_name: str) -> dict:
        """Register a new client application. Returns client_id and client_secret."""
        resp = httpx.post(
            self._url("/auth/register"),
            json={"app_name": app_name},
            timeout=self.timeout,
        )
        data = self._handle_response(resp)
        # Auto-store credentials
        self._client_id = data.get("client_id")
        self._client_secret = data.get("client_secret")
        self._app_name = app_name
        return data

    def get_token(self, client_id: Optional[str] = None, client_secret: Optional[str] = None) -> dict:
        """Get a JWT token. Uses stored credentials if not provided."""
        cid = client_id or self._client_id
        csec = client_secret or self._client_secret
        if not cid or not csec:
            raise IronVaultError(400, "No client credentials. Call register_client() first.")
        resp = httpx.post(
            self._url("/auth/token"),
            json={"client_id": cid, "client_secret": csec},
            timeout=self.timeout,
        )
        data = self._handle_response(resp)
        # Auto-store token
        self._token = data.get("access_token")
        return data

    def list_clients(self) -> list:
        """List all registered clients."""
        resp = httpx.get(self._url("/auth/clients"), timeout=self.timeout)
        return self._handle_response(resp)

    def set_acl(self, client_id: str, allowed_secrets: list[str]) -> dict:
        """Set ACL for a client."""
        resp = httpx.put(
            self._url(f"/auth/clients/{client_id}/acl"),
            json={"allowed_secrets": allowed_secrets},
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    # ── Backup ───────────────────────────────────────────────────────────

    def backup_export(self, passphrase: str) -> dict:
        """Export encrypted backup."""
        resp = httpx.post(
            self._url("/backup/export"),
            json={"passphrase": passphrase, "data": ""},
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    def backup_restore(self, passphrase: str, data: str) -> dict:
        """Restore from encrypted backup."""
        resp = httpx.post(
            self._url("/backup/restore"),
            json={"passphrase": passphrase, "data": data},
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    # ── Audit ────────────────────────────────────────────────────────────

    def audit_log(self, limit: int = 100, offset: int = 0) -> list:
        """Get audit log entries."""
        resp = httpx.get(
            self._url("/audit"),
            params={"limit": limit, "offset": offset},
            timeout=self.timeout,
        )
        return self._handle_response(resp)

    # ── Convenience ──────────────────────────────────────────────────────

    def auto_auth(self, app_name: str) -> str:
        """Register a client and get a token in one step. Returns the token."""
        self.register_client(app_name)
        data = self.get_token()
        return data["access_token"]
