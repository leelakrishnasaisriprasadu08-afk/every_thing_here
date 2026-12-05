"""Pydantic v2 schemas for Phase 1 Multi-Step Authentication."""

from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="Local Workstation", max_length=120)


class RegisterResponse(BaseModel):
    message: str
    user_id: str | None = None
    local_verification_token: str | None = None


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    token: str = Field(min_length=16, max_length=256)


class MFASetupInitRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class MFASetupInitResponse(BaseModel):
    provisioning_uri: str
    totp_secret_for_setup: str


class MFAConfirmRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    totp_code: str = Field(pattern=r"^\d{6}$")


class MFAConfirmResponse(BaseModel):
    message: str
    backup_codes: list[str]


class LoginStep1Request(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="Local Workstation", max_length=120)


class LoginStep1Response(BaseModel):
    status: str = "mfa_required"
    pre_auth_token: str


class LoginStep2MFARequest(BaseModel):
    pre_auth_token: str
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")
    backup_code: str | None = Field(default=None, min_length=8, max_length=32)
    device_fingerprint: str = Field(min_length=8, max_length=256)


class AuthTokensResponse(BaseModel):
    status: str  # "authenticated" | "device_approval_required"
    access_token: str | None = None
    refresh_token: str | None = None
    device_approval_token: str | None = None
    message: str | None = None


class ApproveDeviceRequest(BaseModel):
    email: EmailStr
    device_approval_token: str
    totp_code: str = Field(pattern=r"^\d{6}$")


class RefreshRequest(BaseModel):
    refresh_token: str
    device_fingerprint: str = Field(min_length=8, max_length=256)


class DeleteAccountRequest(BaseModel):
    password: str = Field(min_length=12, max_length=128)
    totp_code: str = Field(pattern=r"^\d{6}$")
