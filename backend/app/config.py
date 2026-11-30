"""Application configuration loaded strictly from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
MAX_KEEP_SIGNED_IN_DAYS = 14

PLACEHOLDER_MARKERS = (
    "placeholder",
    "change_me",
    "changeme",
    "replace_with",
    "your_secret",
    "example",
)


class Settings(BaseSettings):
    """Typed settings loaded strictly from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=(str(BACKEND_DIR / ".env"), ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
        populate_by_name=True,
    )

    APP_NAME: str = Field(default="AgentVaultX")
    APP_ENV: str = Field(default="development")
    DEBUG: bool = Field(default=False)

    # Database paths must come strictly from environment variables (never hardcoded defaults)
    DATABASE_URL: str = Field(..., description="Metadata database connection URL")
    DEMO_DATABASE_URL: str = Field(..., description="Protected demo delivery database URL")

    # Auth & JWT settings come strictly from environment variables
    SECRET_KEY: str = Field(
        ...,
        min_length=16,
        validation_alias=AliasChoices("SECRET_KEY", "JWT_SECRET_KEY"),
        description="Secret key for signing JWT access tokens",
    )
    JWT_ALGORITHM: str = Field(
        ...,
        description="JWT signing algorithm (e.g., HS256)",
    )
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(
        ...,
        ge=1,
        le=1440,
        validation_alias=AliasChoices(
            "ACCESS_TOKEN_EXPIRE_MINUTES", "JWT_ACCESS_TOKEN_EXPIRE_MINUTES"
        ),
        description="JWT access token lifetime in minutes",
    )

    # WebAuthn / Passkey settings loaded strictly from environment variables
    WEBAUTHN_RP_ID: str = Field(..., description="WebAuthn Relying Party ID (e.g., localhost)")
    WEBAUTHN_RP_NAME: str = Field(..., description="WebAuthn Relying Party display name")
    WEBAUTHN_ORIGIN: str = Field(..., description="Expected WebAuthn client origin URL")
    WEBAUTHN_CHALLENGE_EXPIRE_SECONDS: int = Field(default=120, ge=15, le=600)
    ENROLLMENT_CODE_EXPIRE_MINUTES: int = Field(default=10, ge=1, le=60)

    # Development-only direct loopback sign-in (forbidden outside APP_ENV == "development")
    DEV_AUTO_LOGIN: bool = Field(default=False)

    # Legacy password login disabled by default; kept behind flag for emergency recovery
    PASSWORD_LOGIN_ENABLED: bool = Field(default=False)

    # Longer-lived "Keep me signed in" token lifetime (days); hard-capped at 14
    KEEP_SIGNED_IN_DAYS: int = Field(default=7, ge=1)

    LOGIN_MAX_FAILED_ATTEMPTS: int = Field(default=5, ge=1, le=50)
    LOGIN_LOCKOUT_MINUTES: int = Field(default=15, ge=1, le=1440)

    ENCRYPTION_KEY: str = Field(
        ..., min_length=16, description="Key for encrypting stored DB credentials"
    )

    SANDBOX_TIMEOUT_SECONDS: int = Field(default=5, ge=1, le=60)
    SANDBOX_TEMP_DIR: str = Field(default="./data/sandbox")
    SQL_MAX_LENGTH: int = Field(
        default=8192,
        ge=64,
        le=100000,
        description="Maximum allowed SQL query character length accepted by the SQL validator",
    )
    REFUND_APPROVAL_THRESHOLD: float = Field(
        default=100.0,
        gt=0.0,
        description="Refund amount above which refund-agent UPDATE requires admin approval",
    )
    APPROVAL_EXPIRY_MINUTES: int = Field(
        default=30,
        ge=1,
        le=10080,
        description="Minutes before a pending approval request automatically expires",
    )

    CORS_ORIGINS: str = Field(default="http://localhost:5173")
    RATE_LIMIT_DEFAULT: str = Field(default="100/minute")
    RATE_LIMIT_AUTH: str = Field(default="10/minute")

    @field_validator(
        "DATABASE_URL",
        "DEMO_DATABASE_URL",
        "SECRET_KEY",
        "JWT_ALGORITHM",
        "WEBAUTHN_RP_ID",
        "WEBAUTHN_RP_NAME",
        "WEBAUTHN_ORIGIN",
    )
    @classmethod
    def validate_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Required environment variable must not be empty")
        return cleaned

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        if value.lower() == "none":
            raise ValueError("JWT_ALGORITHM 'none' is insecure and forbidden")
        return value

    @field_validator("KEEP_SIGNED_IN_DAYS")
    @classmethod
    def cap_keep_signed_in_days(cls, value: int) -> int:
        return min(value, MAX_KEEP_SIGNED_IN_DAYS)

    @field_validator("CORS_ORIGINS")
    @classmethod
    def validate_cors_no_wildcard(cls, value: str) -> str:
        origins = [o.strip() for o in value.split(",") if o.strip()]
        if "*" in origins:
            raise ValueError("Wildcard '*' is not allowed in CORS_ORIGINS")
        return value

    @field_validator("SANDBOX_TEMP_DIR")
    @classmethod
    def validate_sandbox_temp_dir(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("SANDBOX_TEMP_DIR must be a valid non-empty directory path")
        if cleaned.startswith("\\\\") or cleaned.startswith("//"):
            raise ValueError("UNC network paths are forbidden for SANDBOX_TEMP_DIR")
        normalized_parts = [
            seg for seg in cleaned.replace("\\", "/").split("/") if seg
        ]
        if ".." in normalized_parts:
            raise ValueError("Path traversal ('..') is forbidden in SANDBOX_TEMP_DIR")
        return cleaned

    @model_validator(mode="after")
    def validate_non_dev_secret_key(self) -> "Settings":
        """Refuse to start outside development mode if DEV_AUTO_LOGIN is enabled or keys are weak."""
        if self.DEV_AUTO_LOGIN and self.APP_ENV.strip() != "development":
            raise ValueError(
                "Application refuses to start when DEV_AUTO_LOGIN=true while "
                "APP_ENV is not 'development'."
            )

        env_normalized = self.APP_ENV.strip().lower()
        if env_normalized not in ("development", "dev"):
            lowered_secret = self.SECRET_KEY.lower()
            if len(self.SECRET_KEY) < 32 or any(
                marker in lowered_secret for marker in PLACEHOLDER_MARKERS
            ):
                raise ValueError(
                    "Application refuses to start outside development mode when "
                    "SECRET_KEY is missing, shorter than 32 characters, or a placeholder value."
                )
            lowered_enc = self.ENCRYPTION_KEY.lower()
            if len(self.ENCRYPTION_KEY) < 32 or any(
                marker in lowered_enc for marker in PLACEHOLDER_MARKERS
            ):
                raise ValueError(
                    "Application refuses to start outside development mode when "
                    "ENCRYPTION_KEY is shorter than 32 characters or a placeholder value."
                )
        return self

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
