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
    user_identity: str | None = None
    auth_method: str | None = None
    hex_record_id: str | None = None
    hex_payload_preview: str | None = None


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


class PhoneSendOTPRequest(BaseModel):
    phone: str = Field(min_length=7, max_length=24)
    device_fingerprint: str = Field(min_length=8, max_length=256)


class PhoneSendOTPResponse(BaseModel):
    challenge_id: str
    phone_normalized: str
    phone_hex: str
    expires_in_seconds: int = 300
    delivery_channel: str
    local_otp_preview: str | None = None


class PhoneVerifyOTPRequest(BaseModel):
    challenge_id: str
    phone: str = Field(min_length=7, max_length=24)
    otp_code: str = Field(pattern=r"^\d{6}$")
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="Mobile Web Session", max_length=120)


class OAuthLoginRequest(BaseModel):
    provider: str = Field(pattern=r"^(google|github)$")
    email: EmailStr
    display_name: str = Field(default="OAuth User", max_length=120)
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="OAuth Browser", max_length=120)


class PasskeyRegisterOptionsRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    rp_id: str = Field(default="127.0.0.1", max_length=120)
    device_fingerprint: str = Field(min_length=8, max_length=256)


class PasskeyRegisterVerifyRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    challenge_hex: str = Field(pattern=r"^[0-9a-fA-F]{32,256}$")
    credential_id_hex: str = Field(pattern=r"^[0-9a-fA-F]{16,1024}$")
    public_key_hex: str = Field(pattern=r"^[0-9a-fA-F]{16,4096}$")
    rp_id: str = Field(default="127.0.0.1", max_length=120)
    device_name: str = Field(default="WebAuthn Passkey", max_length=120)
    device_fingerprint: str = Field(min_length=8, max_length=256)


class PasskeyLoginOptionsRequest(BaseModel):
    email: str | None = Field(default=None, max_length=255)
    rp_id: str = Field(default="127.0.0.1", max_length=120)


class PasskeyLoginVerifyRequest(BaseModel):
    challenge_hex: str = Field(pattern=r"^[0-9a-fA-F]{32,256}$")
    credential_id_hex: str = Field(pattern=r"^[0-9a-fA-F]{16,1024}$")
    authenticator_data_hex: str = Field(default="", max_length=4096)
    client_data_json_hex: str = Field(default="", max_length=8192)
    device_fingerprint: str = Field(min_length=8, max_length=256)
    device_name: str = Field(default="Passkey WebAuthn Device", max_length=120)
