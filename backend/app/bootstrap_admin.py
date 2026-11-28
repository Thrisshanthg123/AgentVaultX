"""Bootstrap CLI to enroll/revoke passkeys or manage emergency admin recovery.

Usage:
    python -m app.bootstrap_admin --enroll-passkey
    python -m app.bootstrap_admin --revoke-passkeys
    python -m app.bootstrap_admin
    python -m app.bootstrap_admin --reset-password

Security guarantees:
- Enrollment is possible ONLY from the local machine via `--enroll-passkey`, which
  creates the single private admin account if missing and prints a random, 10-minute,
  single-use enrollment code stored strictly as a SHA-256 hash.
- `--revoke-passkeys` revokes all registered passkeys and unused enrollment codes and
  increments `token_version` so all previously issued JWTs are immediately invalidated.
- Passwords are NEVER accepted via command-line arguments.
"""

from datetime import datetime, timezone
import getpass
import os
import secrets
import sys
from typing import List, Optional, Tuple

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database import Base, get_meta_engine, get_session_factory
from app.models import (
    AuditLog,
    PasskeyCredential,
    PasskeyEnrollmentCode,
    User,
    WebAuthnChallenge,
)
from app.security.passkey import issue_enrollment_code
from app.security.passwords import (
    MIN_ADMIN_PASSWORD_LENGTH,
    hash_password,
    validate_password_strength,
)


class BootstrapError(Exception):
    """Raised when administrator bootstrap or passkey management preconditions fail."""


def ensure_single_admin_for_passkey(
    db: Session, *, username: Optional[str] = None
) -> User:
    """Return existing admin or create the single admin account without password/email prompts."""
    existing_admin = db.execute(
        select(User).where(User.role == "admin")
    ).scalar_one_or_none()
    if existing_admin is not None:
        return existing_admin

    resolved_username = (
        (username or os.environ.get("ADMIN_USERNAME", "")).strip() or "vault-admin"
    )
    internal_unusable_secret = secrets.token_urlsafe(32)
    admin_user = User(
        username=resolved_username,
        email=f"{resolved_username}@local.invalid",
        password_hash=hash_password(internal_unusable_secret),
        role="admin",
        is_active=True,
    )
    db.add(admin_user)
    db.flush()

    db.add(
        AuditLog(
            event_type="BOOTSTRAP_ADMIN_CREATED",
            actor_type="system",
            user_id=admin_user.id,
            reason="Private administrator provisioned locally for passkey enrollment",
            details={"username": admin_user.username, "role": "admin"},
        )
    )
    db.flush()
    return admin_user


def enroll_passkey_bootstrap(
    db: Session, *, username: Optional[str] = None
) -> Tuple[User, str, datetime]:
    """Ensure single admin exists and issue a single-use 10-minute passkey enrollment code."""
    admin_user = ensure_single_admin_for_passkey(db, username=username)
    raw_code, expires_at = issue_enrollment_code(db, admin_user)

    db.add(
        AuditLog(
            event_type="PASSKEY_ENROLLMENT_CODE_ISSUED",
            actor_type="system",
            user_id=admin_user.id,
            reason="One-time local passkey enrollment code generated via bootstrap CLI",
            details={
                "username": admin_user.username,
                "expires_at": expires_at.isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(admin_user)
    return admin_user, raw_code, expires_at


def revoke_all_passkeys(db: Session) -> int:
    """Revoke all passkey credentials, void unused enrollment codes, and invalidate old JWTs."""
    admin_user = db.execute(
        select(User).where(User.role == "admin")
    ).scalar_one_or_none()
    if admin_user is None:
        raise BootstrapError("No administrator account exists yet.")

    now = datetime.now(timezone.utc)
    active_creds = (
        db.execute(
            select(PasskeyCredential).where(
                PasskeyCredential.user_id == admin_user.id,
                PasskeyCredential.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for cred in active_creds:
        cred.revoked_at = now

    unused_codes = (
        db.execute(
            select(PasskeyEnrollmentCode).where(
                PasskeyEnrollmentCode.user_id == admin_user.id,
                PasskeyEnrollmentCode.used_at.is_(None),
                PasskeyEnrollmentCode.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for code_row in unused_codes:
        code_row.revoked_at = now

    db.execute(
        delete(WebAuthnChallenge).where(WebAuthnChallenge.user_id == admin_user.id)
    )

    # Incrementing token_version invalidates all previously issued JWTs immediately
    admin_user.token_version = (admin_user.token_version or 1) + 1
    admin_user.failed_login_attempts = 0
    admin_user.locked_until = None

    db.add(
        AuditLog(
            event_type="PASSKEY_CREDENTIALS_REVOKED",
            actor_type="system",
            user_id=admin_user.id,
            reason="All passkey credentials and active JWT tokens revoked via bootstrap CLI",
            details={
                "username": admin_user.username,
                "revoked_passkey_count": len(active_creds),
                "new_token_version": admin_user.token_version,
            },
        )
    )
    db.commit()
    return len(active_creds)


def bootstrap_admin_account(
    db: Session,
    *,
    username: str,
    password: str,
    email: Optional[str] = None,
) -> User:
    """Create the single admin user with emergency recovery password if none exists."""
    cleaned_username = (username or "").strip()
    if not cleaned_username:
        raise BootstrapError("Username must not be empty.")

    existing_admin = db.execute(
        select(User).where(User.role == "admin")
    ).scalar_one_or_none()
    if existing_admin is not None:
        raise BootstrapError(
            f"Refused: An administrator account ('{existing_admin.username}') already exists."
        )

    existing_username = db.execute(
        select(User).where(User.username == cleaned_username)
    ).scalar_one_or_none()
    if existing_username is not None:
        raise BootstrapError(f"Refused: Username '{cleaned_username}' is already taken.")

    validate_password_strength(password)
    pwd_hash = hash_password(password)
    resolved_email = (email or f"{cleaned_username}@example.test").strip()

    admin_user = User(
        username=cleaned_username,
        email=resolved_email,
        password_hash=pwd_hash,
        role="admin",
        is_active=True,
    )
    db.add(admin_user)
    db.flush()

    db.add(
        AuditLog(
            event_type="BOOTSTRAP_ADMIN_CREATED",
            actor_type="system",
            user_id=admin_user.id,
            reason="Initial administrator account provisioned via bootstrap_admin",
            details={"username": admin_user.username, "role": "admin"},
        )
    )
    db.commit()
    db.refresh(admin_user)
    return admin_user


def reset_admin_password(db: Session, *, new_password: str) -> User:
    """Reset the existing administrator's emergency Argon2id password hash and clear lockout."""
    admin_user = db.execute(
        select(User).where(User.role == "admin")
    ).scalar_one_or_none()
    if admin_user is None:
        raise BootstrapError(
            "No administrator account exists yet. Run `python -m app.bootstrap_admin` first."
        )

    validate_password_strength(new_password)
    admin_user.password_hash = hash_password(new_password)
    admin_user.failed_login_attempts = 0
    admin_user.locked_until = None
    admin_user.token_version = (admin_user.token_version or 1) + 1

    db.add(
        AuditLog(
            event_type="BOOTSTRAP_ADMIN_PASSWORD_RESET",
            actor_type="system",
            user_id=admin_user.id,
            reason="Administrator emergency password rotated and lockout cleared",
            details={"username": admin_user.username},
        )
    )
    db.commit()
    db.refresh(admin_user)
    return admin_user


def _prompt_verified_password(prompt_label: str) -> Optional[str]:
    password = getpass.getpass(prompt_label)
    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        print(
            f"Error: Password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters long.",
            file=sys.stderr,
        )
        return None

    confirm_password = getpass.getpass("Confirm password: ")
    if password != confirm_password:
        print("Error: Passwords do not match.", file=sys.stderr)
        return None
    return password


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for `python -m app.bootstrap_admin`."""
    args = sys.argv[1:] if argv is None else argv
    allowed_single_flags = {
        "--enroll-passkey",
        "--revoke-passkeys",
        "--reset-password",
    }

    if args and (len(args) != 1 or args[0] not in allowed_single_flags):
        print(
            "Error: Invalid arguments. Credentials are never accepted via CLI flags. "
            "Supported flags: --enroll-passkey, --revoke-passkeys, --reset-password.",
            file=sys.stderr,
        )
        return 2

    mode = args[0] if args else "bootstrap-password"

    engine = get_meta_engine()
    Base.metadata.create_all(bind=engine)
    session_factory = get_session_factory()

    with session_factory() as db:
        if mode == "--enroll-passkey":
            admin_user, raw_code, expires_at = enroll_passkey_bootstrap(db)
            print("Passkey Enrollment Ready")
            print(f"  Administrator : {admin_user.username}")
            print(f"  One-Time Code : {raw_code}")
            print(f"  Expires (UTC) : {expires_at.isoformat()}")
            print("  Enroll URL    : http://localhost:5173/enroll")
            return 0

        if mode == "--revoke-passkeys":
            try:
                revoked_count = revoke_all_passkeys(db)
            except BootstrapError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            print(
                f"Success: Revoked {revoked_count} passkey(s) and invalidated all active JWT sessions."
            )
            return 0

        if mode == "--reset-password":
            existing_admin = db.execute(
                select(User).where(User.role == "admin")
            ).scalar_one_or_none()
            if existing_admin is None:
                print(
                    "Error: No administrator account exists yet.",
                    file=sys.stderr,
                )
                return 1

            new_password = _prompt_verified_password(
                f"New recovery password for '{existing_admin.username}' (minimum {MIN_ADMIN_PASSWORD_LENGTH} characters): "
            )
            if new_password is None:
                return 1

            try:
                updated = reset_admin_password(db, new_password=new_password)
            except (BootstrapError, ValueError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1

            print(
                f"Success: Emergency password reset and lockout cleared for '{updated.username}'."
            )
            return 0

        existing_admin = db.execute(
            select(User).where(User.role == "admin")
        ).scalar_one_or_none()
        if existing_admin is not None:
            print(
                f"Refused: An administrator account ('{existing_admin.username}') already exists.",
                file=sys.stderr,
            )
            return 1

        username = os.environ.get("ADMIN_USERNAME", "").strip()
        if not username:
            username = input("Admin username: ").strip()
        if not username:
            print("Error: Admin username must not be empty.", file=sys.stderr)
            return 1

        password = _prompt_verified_password(
            f"Admin recovery password (minimum {MIN_ADMIN_PASSWORD_LENGTH} characters): "
        )
        if password is None:
            return 1

        try:
            created = bootstrap_admin_account(
                db,
                username=username,
                password=password,
            )
        except (BootstrapError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        print(f"Success: Bootstrapped administrator '{created.username}' (id={created.id}).")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
