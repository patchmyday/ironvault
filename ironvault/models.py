"""Pydantic models for IronVault."""
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime


class InitRequest(BaseModel):
    passphrase: str = Field(..., min_length=8)
    enable_totp: bool = False
    generate_keyfile: bool = False


class UnlockRequest(BaseModel):
    passphrase: str
    totp_code: Optional[str] = None
    keyfile_path: Optional[str] = None


class SecretCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    value: str
    tags: Optional[str] = None


class SecretResponse(BaseModel):
    name: str
    value: str
    tags: Optional[str] = None
    created_at: str
    updated_at: str


class SecretListItem(BaseModel):
    name: str
    tags: Optional[str] = None
    created_at: str
    updated_at: str


class ClientRegister(BaseModel):
    app_name: str = Field(..., min_length=1, max_length=255)


class ClientTokenRequest(BaseModel):
    client_id: str
    client_secret: str


class ACLUpdate(BaseModel):
    allowed_secrets: list[str]


class StatusResponse(BaseModel):
    locked: bool
    uptime_seconds: float
    secret_count: int
    totp_enabled: bool
    keyfile_enabled: bool
    idle_timeout_minutes: int


class BackupRestoreRequest(BaseModel):
    passphrase: str
    data: str  # base64 encoded encrypted backup


class InitResponse(BaseModel):
    message: str
    totp_secret: Optional[str] = None
    totp_uri: Optional[str] = None
    keyfile_path: Optional[str] = None
