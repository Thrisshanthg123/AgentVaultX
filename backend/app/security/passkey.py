"""WebAuthn / Passkey ceremony engine using py_webauthn.

Security properties:
- Enrollment codes are high-entropy random strings stored ONLY as SHA-256 hashes,
  valid for ENROLLMENT_CODE_EXPIRE_MINUTES (default 10m), and strictly single-use.
- Registration and authentication challenges are stored server-side in SQLite
  (`webauthn_challenges`), expire quickly, and are deleted immediately upon first
  verification attempt (preventing replay even on failed attempts).
- Verifies signature, challenge, RP ID, origin, and authenticator sign_count.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from typing import Any, Dict, Optional, Tuple
import uuid

from sqlalchemy import delete, select
from sqlalchemy.orm import Session
import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import get_settings
from app.models import (
    PasskeyCredential,
    PasskeyEnrollmentCode,
    User,
    WebAuthnChallenge,
)


class PasskeyError(Exception):
    """Generic error raised when passkey enrollment or authentication fails."""


class NoPasskeyRegisteredError(PasskeyError):
    """Raised when login options are requested before any active passkey is enrolled."""


class AccountLockedError(PasskeyError):
    """Raised when the administrator account is under temporary brute-force lockout."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_enrollment_code(raw_code: str) -> str:
    """Compute deterministic SHA-256 hex digest of an enrollment code."""
    cleaned = (raw_code or "").strip()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def purge_expired_challenges(db: Session) -> None:
    """Delete expired WebAuthn challenges."""
    now = datetime.now(timezone.utc)
    db.execute(delete(WebAuthnChallenge).where(WebAuthnChallenge.expires_at <= now))


def issue_enrollment_code(db: Session, user: User) -> Tuple[str, datetime]:
    """Revoke prior unused enrollment codes and issue a fresh 10-minute single-use code."""
    settings = get_settings()
    now = datetime.now(timezone.utc)

    prior_codes = (
        db.execute(
            select(PasskeyEnrollmentCode).where(
                PasskeyEnrollmentCode.user_id == user.id,
                PasskeyEnrollmentCode.used_at.is_(None),
                PasskeyEnrollmentCode.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for row in prior_codes:
        row.revoked_at = now

    raw_code = secrets.token_urlsafe(24)
    expires_at = now + timedelta(minutes=settings.ENROLLMENT_CODE_EXPIRE_MINUTES)
    db.add(
        PasskeyEnrollmentCode(
            user_id=user.id,
            code_hash=hash_enrollment_code(raw_code),
            expires_at=expires_at,
        )
    )
    db.flush()
    return raw_code, expires_at


def validate_enrollment_code(db: Session, raw_code: str) -> PasskeyEnrollmentCode:
    """Validate that an enrollment code exists, is unused, unrevoked, and unexpired."""
    if not raw_code or not raw_code.strip():
        raise PasskeyError("Invalid or expired enrollment code.")

    now = datetime.now(timezone.utc)
    candidate_hash = hash_enrollment_code(raw_code)

    code_row = db.execute(
        select(PasskeyEnrollmentCode).where(
            PasskeyEnrollmentCode.code_hash == candidate_hash
        )
    ).scalar_one_or_none()

    if code_row is None:
        raise PasskeyError("Invalid or expired enrollment code.")
    if not secrets.compare_digest(code_row.code_hash, candidate_hash):
        raise PasskeyError("Invalid or expired enrollment code.")
    if code_row.used_at is not None or code_row.revoked_at is not None:
        raise PasskeyError("Invalid or expired enrollment code.")
    if _ensure_utc(code_row.expires_at) <= now:
        raise PasskeyError("Invalid or expired enrollment code.")

    return code_row


def begin_passkey_registration(
    db: Session,
    *,
    enrollment_code: str,
) -> Tuple[str, Dict[str, Any], User]:
    """Validate enrollment code, store single-use challenge, and return PublicKeyCredentialCreationOptions JSON."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    purge_expired_challenges(db)

    code_row = validate_enrollment_code(db, enrollment_code)
    user = db.execute(select(User).where(User.id == code_row.user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise PasskeyError("Invalid or expired enrollment code.")

    active_creds = (
        db.execute(
            select(PasskeyCredential).where(
                PasskeyCredential.user_id == user.id,
                PasskeyCredential.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    exclude_descriptors = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(cred.credential_id))
        for cred in active_creds
    ]

    options = webauthn.generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=settings.WEBAUTHN_RP_NAME,
        user_id=str(user.id).encode("utf-8"),
        user_name=user.username,
        user_display_name=user.username,
        exclude_credentials=exclude_descriptors,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        timeout=settings.WEBAUTHN_CHALLENGE_EXPIRE_SECONDS * 1000,
    )

    challenge_id = uuid.uuid4().hex
    challenge_b64 = bytes_to_base64url(options.challenge)
    db.add(
        WebAuthnChallenge(
            challenge_id=challenge_id,
            ceremony_type="registration",
            challenge_b64=challenge_b64,
            user_id=user.id,
            enrollment_code_id=code_row.id,
            expires_at=now + timedelta(seconds=settings.WEBAUTHN_CHALLENGE_EXPIRE_SECONDS),
        )
    )
    db.commit()

    options_dict: Dict[str, Any] = json.loads(webauthn.options_to_json(options))
    return challenge_id, options_dict, user


def complete_passkey_registration(
    db: Session,
    *,
    enrollment_code: str,
    challenge_id: str,
    credential: Dict[str, Any],
    label: Optional[str] = None,
) -> Tuple[PasskeyCredential, User]:
    """Consume single-use challenge & enrollment code, verify attestation, and persist PasskeyCredential."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    purge_expired_challenges(db)

    challenge_row = db.execute(
        select(WebAuthnChallenge).where(
            WebAuthnChallenge.challenge_id == challenge_id,
            WebAuthnChallenge.ceremony_type == "registration",
        )
    ).scalar_one_or_none()

    if challenge_row is None:
        raise PasskeyError("Passkey registration verification failed.")

    # Single-use guarantee: delete challenge immediately before verification
    expected_challenge_b64 = challenge_row.challenge_b64
    expected_code_id = challenge_row.enrollment_code_id
    target_user_id = challenge_row.user_id
    challenge_expires_at = _ensure_utc(challenge_row.expires_at)

    db.delete(challenge_row)
    db.commit()

    if challenge_expires_at <= now:
        raise PasskeyError("Passkey registration verification failed.")

    code_row = validate_enrollment_code(db, enrollment_code)
    if code_row.id != expected_code_id or code_row.user_id != target_user_id:
        raise PasskeyError("Passkey registration verification failed.")

    user = db.execute(select(User).where(User.id == target_user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise PasskeyError("Passkey registration verification failed.")

    try:
        verified = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(expected_challenge_b64),
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            require_user_presence=True,
            require_user_verification=False,
        )
    except Exception as exc:
        raise PasskeyError("Passkey registration verification failed.") from exc

    cred_id_b64 = bytes_to_base64url(verified.credential_id)
    existing_cred = db.execute(
        select(PasskeyCredential).where(PasskeyCredential.credential_id == cred_id_b64)
    ).scalar_one_or_none()
    if existing_cred is not None:
        raise PasskeyError("Passkey registration verification failed.")

    code_row.used_at = now
    user.failed_login_attempts = 0
    user.locked_until = None

    cleaned_label = (label or "Primary Passkey").strip()[:128] or "Primary Passkey"
    passkey_cred = PasskeyCredential(
        user_id=user.id,
        credential_id=cred_id_b64,
        public_key=bytes_to_base64url(verified.credential_public_key),
        sign_count=verified.sign_count,
        label=cleaned_label,
    )
    db.add(passkey_cred)
    db.flush()
    return passkey_cred, user


def begin_passkey_authentication(
    db: Session,
) -> Tuple[str, Dict[str, Any], User]:
    """Generate a single-use server-side WebAuthn login challenge for the active admin's passkeys."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    purge_expired_challenges(db)

    admin = db.execute(
        select(User).where(User.role == "admin", User.is_active.is_(True))
    ).scalar_one_or_none()
    if admin is None:
        raise NoPasskeyRegisteredError("No passkey is registered for this console.")

    if admin.locked_until is not None:
        locked_utc = _ensure_utc(admin.locked_until)
        if locked_utc > now:
            raise AccountLockedError(
                "Account temporarily locked due to repeated failed sign-in attempts."
            )
        admin.failed_login_attempts = 0
        admin.locked_until = None

    active_creds = (
        db.execute(
            select(PasskeyCredential).where(
                PasskeyCredential.user_id == admin.id,
                PasskeyCredential.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    if not active_creds:
        raise NoPasskeyRegisteredError("No passkey is registered for this console.")

    allow_descriptors = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(cred.credential_id))
        for cred in active_creds
    ]

    options = webauthn.generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        allow_credentials=allow_descriptors,
        user_verification=UserVerificationRequirement.PREFERRED,
        timeout=settings.WEBAUTHN_CHALLENGE_EXPIRE_SECONDS * 1000,
    )

    challenge_id = uuid.uuid4().hex
    challenge_b64 = bytes_to_base64url(options.challenge)
    db.add(
        WebAuthnChallenge(
            challenge_id=challenge_id,
            ceremony_type="authentication",
            challenge_b64=challenge_b64,
            user_id=admin.id,
            expires_at=now + timedelta(seconds=settings.WEBAUTHN_CHALLENGE_EXPIRE_SECONDS),
        )
    )
    db.commit()

    options_dict: Dict[str, Any] = json.loads(webauthn.options_to_json(options))
    return challenge_id, options_dict, admin


def complete_passkey_authentication(
    db: Session,
    *,
    challenge_id: str,
    credential: Dict[str, Any],
) -> User:
    """Consume single-use challenge, verify WebAuthn assertion, update sign_count, and return User."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    purge_expired_challenges(db)

    challenge_row = db.execute(
        select(WebAuthnChallenge).where(
            WebAuthnChallenge.challenge_id == challenge_id,
            WebAuthnChallenge.ceremony_type == "authentication",
        )
    ).scalar_one_or_none()

    if challenge_row is None:
        raise PasskeyError("Passkey authentication failed.")

    expected_challenge_b64 = challenge_row.challenge_b64
    target_user_id = challenge_row.user_id
    challenge_expires_at = _ensure_utc(challenge_row.expires_at)

    # Delete challenge immediately so it can NEVER be replayed
    db.delete(challenge_row)
    db.commit()

    if challenge_expires_at <= now:
        raise PasskeyError("Passkey authentication failed.")

    user = db.execute(select(User).where(User.id == target_user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise PasskeyError("Passkey authentication failed.")

    if user.locked_until is not None:
        locked_utc = _ensure_utc(user.locked_until)
        if locked_utc > now:
            raise AccountLockedError(
                "Account temporarily locked due to repeated failed sign-in attempts."
            )
        user.failed_login_attempts = 0
        user.locked_until = None

    submitted_cred_id = credential.get("id") or credential.get("rawId")
    if not isinstance(submitted_cred_id, str) or not submitted_cred_id.strip():
        _record_user_auth_failure(db, user, now)
        raise PasskeyError("Passkey authentication failed.")

    passkey_row = db.execute(
        select(PasskeyCredential).where(
            PasskeyCredential.credential_id == submitted_cred_id.strip(),
            PasskeyCredential.user_id == user.id,
            PasskeyCredential.revoked_at.is_(None),
        )
    ).scalar_one_or_none()

    if passkey_row is None:
        _record_user_auth_failure(db, user, now)
        raise PasskeyError("Passkey authentication failed.")

    try:
        verified = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(expected_challenge_b64),
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            credential_public_key=base64url_to_bytes(passkey_row.public_key),
            credential_current_sign_count=passkey_row.sign_count,
            require_user_verification=False,
        )
    except Exception as exc:
        _record_user_auth_failure(db, user, now)
        raise PasskeyError("Passkey authentication failed.") from exc

    passkey_row.sign_count = verified.new_sign_count
    passkey_row.last_used_at = now
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.flush()
    return user


def _record_user_auth_failure(db: Session, user: User, now: datetime) -> None:
    settings = get_settings()
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= settings.LOGIN_MAX_FAILED_ATTEMPTS:
        user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    db.commit()
