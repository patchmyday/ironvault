"""Integration tests for IronVault.

Starts a real server, runs the full lifecycle through the Python client library.
"""
import os
import sys
import time
import shutil
import signal
import subprocess
import pytest
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from ironvault.client import IronVaultClient, IronVaultError

TEST_PORT = 19876
TEST_PASSPHRASE = "test-passphrase-secure-enough"
BACKUP_PASSPHRASE = "backup-pass-12345678"
TEST_DB_DIR = Path.home() / ".ironvault_test"
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"


@pytest.fixture(scope="module")
def server():
    """Start an IronVault server for testing."""
    # Clean up any previous test data
    real_db = Path.home() / ".ironvault"
    backup_db = Path.home() / ".ironvault_backup_test"
    if real_db.exists():
        if backup_db.exists():
            shutil.rmtree(backup_db)
        real_db.rename(backup_db)

    # Ensure clean state
    db_dir = Path.home() / ".ironvault"
    db_dir.mkdir(parents=True, exist_ok=True)

    venv_python = str(Path(__file__).parent.parent / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parent.parent)

    proc = subprocess.Popen(
        [venv_python, "-c",
         f"import uvicorn; from ironvault.server import app; uvicorn.run(app, host='127.0.0.1', port={TEST_PORT}, log_level='warning')"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Wait for server to be ready
    import httpx
    for i in range(40):
        try:
            resp = httpx.get(f"{BASE_URL}/health", timeout=1)
            if resp.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(0.25)
    else:
        proc.kill()
        out, err = proc.communicate(timeout=5)
        pytest.fail(f"Server did not start.\nstdout: {out.decode()}\nstderr: {err.decode()}")

    yield proc

    # Cleanup
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

    # Restore original DB
    db_dir = Path.home() / ".ironvault"
    if db_dir.exists():
        shutil.rmtree(db_dir)
    if backup_db.exists():
        backup_db.rename(real_db)


@pytest.fixture(scope="module")
def client(server):
    """Create an IronVault client."""
    return IronVaultClient(base_url=BASE_URL)


class TestIronVaultIntegration:
    """Integration test suite — tests run in order within this class."""

    def test_01_health(self, client):
        """Test health endpoint."""
        result = client.health()
        assert result["status"] == "ok"

    def test_02_status_before_init(self, client):
        """Status should work even before init."""
        result = client.status()
        assert "locked" in result

    def test_03_init_vault(self, client):
        """Initialize the vault."""
        result = client.init_vault(TEST_PASSPHRASE)
        assert result["message"] == "Vault initialized successfully"

    def test_04_init_vault_duplicate(self, client):
        """Double init should fail with 409."""
        with pytest.raises(IronVaultError) as exc_info:
            client.init_vault(TEST_PASSPHRASE)
        assert exc_info.value.status_code == 409

    def test_05_unlock_vault(self, client):
        """Unlock the vault."""
        result = client.unlock(TEST_PASSPHRASE)
        assert "unlocked" in result["message"].lower() or "already" in result["message"].lower()

    def test_06_unlock_wrong_passphrase(self, client):
        """Lock and try wrong passphrase."""
        client.lock()
        with pytest.raises(IronVaultError) as exc_info:
            client.unlock("wrong-passphrase-here")
        assert exc_info.value.status_code == 401
        # Unlock again for subsequent tests
        client.unlock(TEST_PASSPHRASE)

    def test_07_store_secret(self, client):
        """Store a secret."""
        result = client.store_secret("db_password", "super-secret-123", tags="database,prod")
        assert "stored" in result["message"].lower()

    def test_08_store_multiple_secrets(self, client):
        """Store multiple secrets."""
        client.store_secret("api_key", "sk-abcdef123456")
        client.store_secret("ssh_key", "-----BEGIN RSA-----", tags="infra")
        result = client.store_secret("config_token", "tok-xyz-789", tags="config")
        assert "stored" in result["message"].lower()

    def test_09_list_secrets(self, client):
        """List all secrets."""
        result = client.list_secrets()
        assert isinstance(result, list)
        assert len(result) >= 4
        names = [s["name"] for s in result]
        assert "db_password" in names
        assert "api_key" in names

    def test_10_get_secret(self, client):
        """Get a specific secret by name."""
        result = client.get_secret("db_password")
        assert result["name"] == "db_password"
        assert result["value"] == "super-secret-123"
        assert result["tags"] == "database,prod"

    def test_11_get_secret_not_found(self, client):
        """Get nonexistent secret should 404."""
        with pytest.raises(IronVaultError) as exc_info:
            client.get_secret("nonexistent_secret")
        assert exc_info.value.status_code == 404

    def test_12_update_secret(self, client):
        """Update an existing secret."""
        client.store_secret("db_password", "new-password-456", tags="database,prod,updated")
        result = client.get_secret("db_password")
        assert result["value"] == "new-password-456"

    def test_13_register_client(self, client):
        """Register a client application."""
        result = client.register_client("test-app")
        assert "client_id" in result
        assert "client_secret" in result
        assert result["client_id"].startswith("iv_")

    def test_14_get_token(self, client):
        """Get a JWT token for the registered client."""
        result = client.get_token()
        assert "access_token" in result
        assert result["token_type"] == "bearer"

    def test_15_get_secret_with_token(self, client):
        """Get secret using token auth."""
        result = client.get_secret("api_key", use_token=True)
        assert result["value"] == "sk-abcdef123456"

    def test_16_set_acl(self, client):
        """Set ACL for the client."""
        result = client.set_acl(client._client_id, ["db_password", "api_key"])
        assert result["message"] == "ACL updated"

    def test_17_acl_enforced(self, client):
        """ACL should restrict access."""
        # Refresh token
        client.get_token()
        # Allowed secret
        result = client.get_secret("db_password", use_token=True)
        assert result["value"] == "new-password-456"
        # Denied secret
        with pytest.raises(IronVaultError) as exc_info:
            client.get_secret("ssh_key", use_token=True)
        assert exc_info.value.status_code == 403

    def test_18_list_clients(self, client):
        """List registered clients."""
        result = client.list_clients()
        assert isinstance(result, list)
        assert len(result) >= 1

    def test_19_backup_export(self, client):
        """Export a backup."""
        result = client.backup_export(BACKUP_PASSPHRASE)
        assert "data" in result
        assert len(result["data"]) > 0
        # Store for restore test
        self.__class__._backup_data = result["data"]

    def test_20_delete_secret(self, client):
        """Delete a secret."""
        result = client.delete_secret("config_token")
        assert "deleted" in result["message"].lower()
        # Verify it's gone
        with pytest.raises(IronVaultError) as exc_info:
            client.get_secret("config_token")
        assert exc_info.value.status_code == 404

    def test_21_backup_restore(self, client):
        """Restore from backup (brings back deleted secret)."""
        result = client.backup_restore(BACKUP_PASSPHRASE, self.__class__._backup_data)
        assert "restored" in result["message"].lower()
        # config_token should be back
        result = client.get_secret("config_token")
        assert result["value"] == "tok-xyz-789"

    def test_22_audit_log(self, client):
        """Check audit log has entries."""
        result = client.audit_log(limit=50)
        assert isinstance(result, list)
        assert len(result) > 0
        actions = [e["action"] for e in result]
        assert "init" in actions or "secret_store" in actions

    def test_23_status_unlocked(self, client):
        """Status should show unlocked state."""
        result = client.status()
        assert result["locked"] is False
        assert result["secret_count"] >= 3

    def test_24_lock_vault(self, client):
        """Lock the vault."""
        result = client.lock()
        assert "locked" in result["message"].lower()

    def test_25_locked_operations_fail(self, client):
        """Operations should fail when locked."""
        with pytest.raises(IronVaultError) as exc_info:
            client.store_secret("test", "value")
        assert exc_info.value.status_code == 423

        with pytest.raises(IronVaultError) as exc_info:
            client.list_secrets()
        assert exc_info.value.status_code == 423

    def test_26_v1_prefix(self, client):
        """V1 prefixed endpoints should work."""
        import httpx
        resp = httpx.get(f"{BASE_URL}/v1/health", timeout=5)
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

        resp = httpx.get(f"{BASE_URL}/v1/status", timeout=5)
        assert resp.status_code == 200
        assert "locked" in resp.json()
