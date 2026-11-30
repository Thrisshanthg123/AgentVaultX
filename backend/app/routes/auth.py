"""Passkey (WebAuthn) and gated emergency-password authentication endpoints."""

from datetime import datetime, timedelta, timezone
import json
from typing import Any, Dict, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models import AuditLog, User
from app.schemas.auth import (
    AuthConfigResponse,
    AuthMethodsResponse,
    LoginRequest,
    LogoutResponse,
    PasskeyEnrollResponse,
    PasskeyLoginVerifyRequest,
    PasskeyOptionsResponse,
    PasskeyRegisterOptionsRequest,
    PasskeyRegisterVerifyRequest,
    TokenResponse,
    UserResponse,
)
from app.security.dependencies import (
    get_current_user,
    get_current_user_and_claims,
    require_admin,
)
from app.security.jwt import create_access_token, revoke_token
from app.security.passkey import (
    AccountLockedError,
    NoPasskeyRegisteredError,
    PasskeyError,
    begin_passkey_authentication,
    begin_passkey_registration,
    complete_passkey_authentication,
    complete_passkey_registration,
)
from app.security.passwords import verify_password_constant_time
from app.security.rate_limit import (
    check_unknown_user_locked,
    get_auth_rate_limit,
    limiter,
    record_unknown_user_failure,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

GENERIC_LOGIN_ERROR = "Invalid username or password"
GENERIC_PASSKEY_AUTH_ERROR = "Passkey authentication failed."
GENERIC_ENROLLMENT_ERROR = "Invalid, expired, or already-used enrollment code."
LOCKOUT_ERROR_MESSAGE = (
    "Account temporarily locked due to repeated failed login attempts. Please try again later."
)
LOOPBACK_HOSTS = ("127.0.0.1", "::1")


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _is_dev_auto_login_allowed(
    request: Request, settings: Optional[Settings] = None
) -> bool:
    """Allow dev auto-login ONLY in development, with DEV_AUTO_LOGIN=true, loopback client, and no X-Forwarded-For."""
    resolved = settings or get_settings()
    if resolved.APP_ENV.strip() != "development":
        return False
    if not resolved.DEV_AUTO_LOGIN:
        return False
    if "x-forwarded-for" in request.headers:
        return False
    client_host = request.client.host if request.client and request.client.host else ""
    if client_host not in LOOPBACK_HOSTS:
        return False
    return True


# ---------------------------------------------------------------------------
# Passkey (WebAuthn) Enrollment Endpoints (local one-time code required)
# ---------------------------------------------------------------------------


@router.post("/passkey/register/options", response_model=PasskeyOptionsResponse)
@limiter.limit(get_auth_rate_limit)
def passkey_register_options(
    request: Request,
    payload: PasskeyRegisterOptionsRequest,
    db: Session = Depends(get_db),
) -> PasskeyOptionsResponse:
    """Return WebAuthn registration options if a valid, unexpired enrollment code is supplied."""
    ip_addr = _client_ip(request)
    try:
        challenge_id, options_dict, _user = begin_passkey_registration(
            db, enrollment_code=payload.enrollment_code
        )
    except PasskeyError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_ENROLLMENT_FAILURE",
                actor_type="system",
                reason="Rejected passkey registration options due to invalid/expired enrollment code",
                details={"stage": "options"},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ENROLLMENT_ERROR,
        ) from exc

    return PasskeyOptionsResponse(challenge_id=challenge_id, options=options_dict)


@router.post(
    "/passkey/register/verify",
    response_model=PasskeyEnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(get_auth_rate_limit)
def passkey_register_verify(
    request: Request,
    payload: PasskeyRegisterVerifyRequest,
    db: Session = Depends(get_db),
) -> PasskeyEnrollResponse:
    """Verify WebAuthn registration attestation, consume enrollment code, and save credential."""
    ip_addr = _client_ip(request)
    try:
        passkey_cred, user = complete_passkey_registration(
            db,
            enrollment_code=payload.enrollment_code,
            challenge_id=payload.challenge_id,
            credential=payload.credential,
            label=payload.label,
        )
    except PasskeyError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_ENROLLMENT_FAILURE",
                actor_type="system",
                reason="Rejected passkey attestation verification",
                details={"stage": "verify"},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ENROLLMENT_ERROR,
        ) from exc

    db.add(
        AuditLog(
            event_type="PASSKEY_ENROLLED",
            actor_type="admin",
            user_id=user.id,
            reason="Registered WebAuthn passkey credential",
            details={
                "username": user.username,
                "passkey_id": passkey_cred.id,
                "label": passkey_cred.label,
            },
            ip_address=ip_addr,
        )
    )
    db.commit()
    db.refresh(passkey_cred)

    return PasskeyEnrollResponse(
        id=passkey_cred.id,
        label=passkey_cred.label,
        created_at=passkey_cred.created_at,
        message="Passkey enrolled successfully.",
    )


# ---------------------------------------------------------------------------
# Passkey (WebAuthn) Authentication Endpoints
# ---------------------------------------------------------------------------


@router.post("/passkey/login/options", response_model=PasskeyOptionsResponse)
@limiter.limit(get_auth_rate_limit)
def passkey_login_options(
    request: Request,
    db: Session = Depends(get_db),
) -> PasskeyOptionsResponse:
    """Generate a short-lived, single-use server-side WebAuthn authentication challenge."""
    ip_addr = _client_ip(request)
    try:
        challenge_id, options_dict, _admin = begin_passkey_authentication(db)
    except NoPasskeyRegisteredError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_LOGIN_FAILURE",
                actor_type="system",
                reason="Passkey sign-in requested before any passkey was registered",
                details={"stage": "options", "code": "NO_PASSKEY_REGISTERED"},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No passkey is registered for this console.",
        ) from exc
    except AccountLockedError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_LOGIN_FAILURE",
                actor_type="admin",
                reason="Passkey sign-in blocked due to temporary lockout",
                details={"stage": "options", "locked": True},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=LOCKOUT_ERROR_MESSAGE,
        ) from exc

    return PasskeyOptionsResponse(challenge_id=challenge_id, options=options_dict)


@router.post("/passkey/login/verify", response_model=TokenResponse)
@limiter.limit(get_auth_rate_limit)
def passkey_login_verify(
    request: Request,
    payload: PasskeyLoginVerifyRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Verify WebAuthn assertion, enforce single-use challenge & sign_count, and issue JWT."""
    settings = get_settings()
    ip_addr = _client_ip(request)

    try:
        user = complete_passkey_authentication(
            db,
            challenge_id=payload.challenge_id,
            credential=payload.credential,
        )
    except AccountLockedError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_LOGIN_FAILURE",
                actor_type="admin",
                reason="Passkey assertion blocked due to temporary lockout",
                details={"stage": "verify", "locked": True},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=LOCKOUT_ERROR_MESSAGE,
        ) from exc
    except PasskeyError as exc:
        db.add(
            AuditLog(
                event_type="PASSKEY_LOGIN_FAILURE",
                actor_type="system",
                reason="Passkey assertion verification failed",
                details={"stage": "verify"},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_PASSKEY_AUTH_ERROR,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    access_token, jti, expires_at = create_access_token(
        user_id=user.id,
        role=user.role,
        token_version=user.token_version or 1,
        keep_signed_in=payload.keep_signed_in,
    )

    db.add(
        AuditLog(
            event_type="PASSKEY_LOGIN_SUCCESS",
            actor_type="admin",
            user_id=user.id,
            reason="Administrator authenticated with passkey",
            details={
                "username": user.username,
                "role": user.role,
                "jti": jti,
                "keep_signed_in": payload.keep_signed_in,
            },
            ip_address=ip_addr,
        )
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=int((expires_at - datetime.now(timezone.utc)).total_seconds()),
    )


@router.get("/config", response_model=AuthConfigResponse)
def auth_config() -> AuthConfigResponse:
    """Tell legacy callers which recovery sign-in capabilities exist (no secrets exposed)."""
    return AuthConfigResponse(
        passkey_enabled=True,
        password_login_enabled=get_settings().PASSWORD_LOGIN_ENABLED,
    )


@router.get("/methods", response_model=AuthMethodsResponse)
def auth_methods(request: Request) -> AuthMethodsResponse:
    """Return public sign-in methods available to this client without leaking config details."""
    settings = get_settings()
    return AuthMethodsResponse(
        dev_login=_is_dev_auto_login_allowed(request, settings),
        password=bool(settings.PASSWORD_LOGIN_ENABLED),
    )


@router.post("/dev-login", response_model=TokenResponse)
@limiter.limit(get_auth_rate_limit)
async def dev_login(
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Development-only direct loopback sign-in for the single bootstrapped administrator."""
    settings = get_settings()
    if not _is_dev_auto_login_allowed(request, settings):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not Found",
        )

    raw_body = (await request.body()).strip()
    if raw_body:
        try:
            parsed_body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=422,
                detail="dev-login does not accept credentials or request parameters.",
            ) from exc
        if not isinstance(parsed_body, dict) or len(parsed_body) > 0:
            raise HTTPException(
                status_code=422,
                detail="dev-login does not accept credentials or request parameters.",
            )

    admins = (
        db.execute(select(User).where(User.role == "admin").order_by(User.id.asc()))
        .scalars()
        .all()
    )
    if not admins:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No administrator account exists. Run python -m app.bootstrap_admin first.",
        )
    if len(admins) > 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multiple administrator accounts found; refusing development sign-in.",
        )

    user = admins[0]
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator account is inactive.",
        )

    now = datetime.now(timezone.utc)
    ip_addr = _client_ip(request)
    user.last_login_at = now

    access_token, jti, expires_at = create_access_token(
        user_id=user.id,
        role=user.role,
        token_version=user.token_version or 1,
        keep_signed_in=False,
    )

    db.add(
        AuditLog(
            event_type="DEV_AUTO_LOGIN",
            actor_type="admin",
            user_id=user.id,
            reason="Administrator signed in via local development auto-login",
            details={
                "username": user.username,
                "role": user.role,
                "jti": jti,
            },
            ip_address=ip_addr,
        )
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=int((expires_at - datetime.now(timezone.utc)).total_seconds()),
    )


# ---------------------------------------------------------------------------
# Gated Emergency Password Login (disabled by default: PASSWORD_LOGIN_ENABLED=false)
# ---------------------------------------------------------------------------


@router.post("/login", response_model=TokenResponse)
@limiter.limit(get_auth_rate_limit)
def login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Emergency recovery password login — disabled unless PASSWORD_LOGIN_ENABLED=true."""
    settings = get_settings()
    if not settings.PASSWORD_LOGIN_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password login is disabled. Sign in with a passkey.",
        )

    now = datetime.now(timezone.utc)
    username = payload.username.strip()
    ip_addr = _client_ip(request)

    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()

    locked_until_utc = _ensure_utc(user.locked_until) if user is not None else None
    if user is not None and locked_until_utc is not None and locked_until_utc <= now:
        user.failed_login_attempts = 0
        user.locked_until = None

    is_locked = (
        (user is not None and locked_until_utc is not None and locked_until_utc > now)
        or (user is None and check_unknown_user_locked(username))
    )
    if is_locked:
        verify_password_constant_time(payload.password, None)
        db.add(
            AuditLog(
                event_type="AUTH_LOGIN_FAILURE",
                actor_type="admin" if user is not None else "system",
                user_id=user.id if user is not None else None,
                reason="Login blocked due to temporary brute-force lockout",
                details={"username": username, "locked": True},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=LOCKOUT_ERROR_MESSAGE,
        )

    password_ok = verify_password_constant_time(
        payload.password,
        user.password_hash if user is not None else None,
    )

    if user is None:
        newly_locked = record_unknown_user_failure(username)
        db.add(
            AuditLog(
                event_type="AUTH_LOGIN_FAILURE",
                actor_type="system",
                user_id=None,
                reason="Failed login attempt for unknown username",
                details={"username": username, "locked": newly_locked},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_LOGIN_ERROR,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        db.add(
            AuditLog(
                event_type="AUTH_LOGIN_FAILURE",
                actor_type="admin",
                user_id=user.id,
                reason="Failed login attempt for inactive account",
                details={"username": user.username, "inactive": True},
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_LOGIN_ERROR,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not password_ok:
        user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
        newly_locked = False
        if user.failed_login_attempts >= settings.LOGIN_MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
            newly_locked = True

        db.add(
            AuditLog(
                event_type="AUTH_LOGIN_FAILURE",
                actor_type="admin",
                user_id=user.id,
                reason="Failed login attempt due to invalid password",
                details={
                    "username": user.username,
                    "failed_attempts": user.failed_login_attempts,
                    "locked": newly_locked,
                },
                ip_address=ip_addr,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_LOGIN_ERROR,
            headers={"WWW-Authenticate": "Bearer"},
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    access_token, jti, expires_at = create_access_token(
        user_id=user.id,
        role=user.role,
        token_version=user.token_version or 1,
        keep_signed_in=payload.keep_signed_in,
    )

    db.add(
        AuditLog(
            event_type="AUTH_LOGIN_SUCCESS",
            actor_type="admin",
            user_id=user.id,
            reason="User authenticated successfully via recovery password",
            details={
                "username": user.username,
                "role": user.role,
                "jti": jti,
                "keep_signed_in": payload.keep_signed_in,
            },
            ip_address=ip_addr,
        )
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=int((expires_at - datetime.now(timezone.utc)).total_seconds()),
    )


@router.post("/logout", response_model=LogoutResponse)
def logout(
    request: Request,
    user_and_claims: Tuple[User, Dict[str, Any]] = Depends(get_current_user_and_claims),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    """Revoke the active JWT token until its expiry and record an audit log entry."""
    user, claims = user_and_claims
    jti = claims["jti"]
    expires_at = datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc)

    revoke_token(db, jti=jti, user_id=user.id, expires_at=expires_at)

    db.add(
        AuditLog(
            event_type="AUTH_LOGOUT",
            actor_type="admin",
            user_id=user.id,
            reason="User logged out and token jti revoked",
            details={"username": user.username, "jti": jti},
            ip_address=_client_ip(request),
        )
    )
    db.commit()

    return LogoutResponse(message="Successfully logged out")


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the currently authenticated user profile (never includes email or password_hash)."""
    return UserResponse.model_validate(current_user)


@router.get("/admin-only", response_model=UserResponse)
def verify_admin_access(admin_user: User = Depends(require_admin)) -> UserResponse:
    """Protected endpoint verifying backend admin role enforcement via require_admin."""
    return UserResponse.model_validate(admin_user)
