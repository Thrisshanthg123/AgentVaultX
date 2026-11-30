"""Phase 2 test suite: Admin bootstrap, --reset-password, Argon2 hashing, JWT auth, logout revocation, RBAC, rate limit, lockout, and audit logging."""

from datetime import datetime, timedelta, timezone
import json
import secrets
from typing import Iterator

from fastapi.testclient import TestClient
import jwt
from pydantic import ValidationError
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.bootstrap_admin import (
    BootstrapError,
    bootstrap_admin_account,
    main as bootstrap_cli_main,
)
from app.config import Settings, get_settings
from app.main import create_app
from app.models import AuditLog, RevokedToken, User
from app.security.jwt import create_access_token, decode_access_token
from app.security.passwords import hash_password
from app.security.rate_limit import reset_rate_limit_and_lockout_state


def _seed_operator(
    db_session: Session, *, is_active: bool = True
) -> tuple[User, str, str]:
    username = f"operator_{secrets.token_hex(4)}"
    secret_value = secrets.token_urlsafe(18)
    admin = User(
        username=username,
        email=f"{username}@example.test",
        password_hash=hash_password(secret_value),
        role="admin",
        is_active=is_active,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin, username, secret_value


# ---------------------------------------------------------------------------
# 1. Config & CORS security checks
# ---------------------------------------------------------------------------


def test_app_refuses_to_start_outside_development_with_placeholder_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Outside development mode, Settings refuses placeholder or short SECRET_KEY."""
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "SECRET_KEY", "PLACEHOLDER_REPLACE_WITH_64_CHAR_RANDOM_HEX_SECRET_KEY"
    )
    get_settings.cache_clear()

    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings()

    monkeypatch.setenv("SECRET_KEY", "too_short_prod_key_123")
    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings()


def test_cors_allows_only_localhost_5173_and_rejects_wildcard(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CORS allows http://localhost:5173 and rejects untrusted origins and wildcard '*'."""
    ok_resp = client.options(
        "/api/auth/login",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ok_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"

    blocked_resp = client.options(
        "/api/auth/login",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in blocked_resp.headers

    monkeypatch.setenv("CORS_ORIGINS", "*")
    get_settings.cache_clear()
    with pytest.raises(ValidationError, match="Wildcard"):
        Settings()


# ---------------------------------------------------------------------------
# 2. Bootstrap script, --reset-password & Argon2 password hashing
# ---------------------------------------------------------------------------


def test_bootstrap_creates_single_admin_with_argon2_and_refuses_second(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bootstrap creates exactly ONE admin (>= 12 char input, Argon2id) and refuses a second."""
    chosen_user = f"boot_{secrets.token_hex(4)}"
    chosen_secret = secrets.token_urlsafe(18)

    # Input shorter than 12 chars is rejected
    with pytest.raises(ValueError, match="12"):
        bootstrap_admin_account(db_session, username="short_op", password="short")

    # CLI rejects arbitrary flags so credentials can never be passed on CLI
    assert bootstrap_cli_main(["--secret", chosen_secret]) == 2

    # Interactive CLI flow via prompt + getpass
    monkeypatch.delenv("ADMIN_USERNAME", raising=False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": chosen_user)
    prompts: Iterator[str] = iter([chosen_secret, chosen_secret])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(prompts))

    exit_code = bootstrap_cli_main([])
    assert exit_code == 0

    created = db_session.execute(
        select(User).where(User.username == chosen_user)
    ).scalar_one()
    assert created.role == "admin"
    assert created.password_hash.startswith("$argon2id$")
    assert chosen_secret not in created.password_hash

    # Attempting to bootstrap a second admin fails via function and CLI
    with pytest.raises(BootstrapError, match="Refused"):
        bootstrap_admin_account(
            db_session,
            username="second_op",
            password=secrets.token_urlsafe(18),
        )

    second_exit_code = bootstrap_cli_main([])
    assert second_exit_code == 1


def test_bootstrap_reset_password_rotates_hash_and_clears_lockout(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`python -m app.bootstrap_admin --reset-password` prompts via getpass, hashes with Argon2id, and clears lockout."""
    # Fails when no admin exists yet
    assert bootstrap_cli_main(["--reset-password"]) == 1

    admin, username, old_secret = _seed_operator(db_session)
    admin.failed_login_attempts = 5
    admin.locked_until = datetime.now(timezone.utc) + timedelta(minutes=30)
    db_session.commit()

    rotated_secret = secrets.token_urlsafe(18)
    prompts: Iterator[str] = iter([rotated_secret, rotated_secret])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(prompts))

    exit_code = bootstrap_cli_main(["--reset-password"])
    assert exit_code == 0

    db_session.expire_all()
    refreshed = db_session.execute(select(User).where(User.id == admin.id)).scalar_one()
    assert refreshed.failed_login_attempts == 0
    assert refreshed.locked_until is None
    assert refreshed.password_hash.startswith("$argon2id$")

    # Old password fails; rotated password succeeds immediately
    old_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": old_secret},
    )
    assert old_resp.status_code == 401

    new_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": rotated_secret},
    )
    assert new_resp.status_code == 200


# ---------------------------------------------------------------------------
# 3. Every protected route requires JWT & no public registration endpoints
# ---------------------------------------------------------------------------


def test_every_protected_route_requires_valid_jwt() -> None:
    """Confirm every non-public API route registered on the FastAPI app rejects missing tokens with 401."""
    public_routes = {
        ("GET", "/health"),
        ("GET", "/api/health"),
        ("GET", "/api/auth/config"),
        ("GET", "/api/auth/methods"),
        ("POST", "/api/auth/dev-login"),
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/passkey/register/options"),
        ("POST", "/api/auth/passkey/register/verify"),
        ("POST", "/api/auth/passkey/login/options"),
        ("POST", "/api/auth/passkey/login/verify"),
    }
    app_instance = create_app()
    openapi_paths = app_instance.openapi()["paths"]
    checked = 0

    with TestClient(app_instance) as local_client:
        for route_path, methods_map in openapi_paths.items():
            for lower_method in methods_map.keys():
                method = lower_method.upper()
                if method in ("HEAD", "OPTIONS"):
                    continue
                if (method, route_path) in public_routes:
                    continue
                target_path = (
                    route_path.replace("{database_id}", "1")
                    .replace("{policy_id}", "1")
                    .replace("{agent_id}", "1")
                    .replace("{query_id}", "1")
                    .replace("{audit_id}", "1")
                    .replace("{approval_id}", "1")
                    .replace("{session_id}", "1")
                )
                kwargs = {"json": {}} if method in ("POST", "PUT", "PATCH") else {}
                resp = local_client.request(method, target_path, **kwargs)
                assert resp.status_code == 401, (
                    f"Expected 401 without JWT on {method} {target_path}, got {resp.status_code}"
                )
                checked += 1

    assert checked >= 7


@pytest.mark.parametrize(
    "path",
    [
        "/api/auth/register",
        "/api/auth/signup",
        "/api/auth/create-admin",
        "/api/users",
        "/api/users/register",
    ],
)
def test_no_public_registration_endpoints_exist(client: TestClient, path: str) -> None:
    """Confirm no public user/admin registration endpoints exist."""
    resp = client.post(
        path,
        json={"username": "attacker", "password": secrets.token_urlsafe(18)},
    )
    assert resp.status_code in (404, 405)


# ---------------------------------------------------------------------------
# 4. Login, /me, generic error messages, inactive user, and hash non-leakage
# ---------------------------------------------------------------------------


def test_valid_login_returns_jwt_claims_and_me_never_leaks_password_hash(
    client: TestClient, db_session: Session
) -> None:
    """Valid login issues JWT (jti, sub, role, exp) and /api/auth/me returns admin without hash."""
    admin, username, secret_value = _seed_operator(db_session)

    # Login without password must fail validation
    assert (
        client.post("/api/auth/login", json={"username": username, "password": ""}).status_code
        == 422
    )

    login_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": secret_value},
    )
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert "access_token" in body
    assert body["token_type"] == "bearer"
    assert admin.password_hash not in login_resp.text
    assert "password_hash" not in body

    claims = decode_access_token(body["access_token"])
    assert {"jti", "sub", "role", "exp"}.issubset(claims.keys())
    assert claims["sub"] == str(admin.id)
    assert claims["role"] == "admin"

    me_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["username"] == username
    assert me_data["role"] == "admin"
    assert "password_hash" not in me_data
    assert admin.password_hash not in me_resp.text


def test_wrong_password_and_unknown_user_return_identical_401_message(
    client: TestClient, db_session: Session
) -> None:
    """Wrong password and unknown user both return 401 with identical generic message."""
    _, username, _ = _seed_operator(db_session)
    wrong_attempt = secrets.token_urlsafe(16)

    wrong_pw_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": wrong_attempt},
    )
    unknown_user_resp = client.post(
        "/api/auth/login",
        json={"username": "nonexistent_person", "password": wrong_attempt},
    )

    assert wrong_pw_resp.status_code == 401
    assert unknown_user_resp.status_code == 401
    assert wrong_pw_resp.json() == {"detail": "Invalid username or password"}
    assert unknown_user_resp.json() == {"detail": "Invalid username or password"}


def test_inactive_user_cannot_login_or_access_protected_routes(
    client: TestClient, db_session: Session
) -> None:
    """Inactive users cannot log in and cannot use pre-existing JWT tokens."""
    inactive_admin, username, secret_value = _seed_operator(db_session, is_active=False)

    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": secret_value},
    )
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Invalid username or password"}

    pre_issued_token, _, _ = create_access_token(
        user_id=inactive_admin.id,
        role="admin",
    )
    me_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {pre_issued_token}"},
    )
    assert me_resp.status_code == 401


# ---------------------------------------------------------------------------
# 5. Missing, malformed, expired, tampered, and revoked tokens -> 401
# ---------------------------------------------------------------------------


def test_missing_malformed_expired_tampered_and_revoked_tokens_return_401(
    client: TestClient, db_session: Session
) -> None:
    """Missing, malformed, expired, tampered, and logged-out/revoked tokens all return 401."""
    admin, username, secret_value = _seed_operator(db_session)

    assert client.get("/api/auth/me").status_code == 401
    assert (
        client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer not-a-valid-jwt"},
        ).status_code
        == 401
    )

    expired_token, _, _ = create_access_token(
        user_id=admin.id,
        role="admin",
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        ).status_code
        == 401
    )

    tampered_token = jwt.encode(
        {
            "jti": "forged_jti",
            "sub": str(admin.id),
            "role": "admin",
            "exp": 9999999999,
        },
        "attacker_wrong_secret_key_000000000000000000",
        algorithm="HS256",
    )
    assert (
        client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {tampered_token}"},
        ).status_code
        == 401
    )

    login_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": secret_value},
    )
    valid_token = login_resp.json()["access_token"]
    claims = decode_access_token(valid_token)

    logout_resp = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert logout_resp.status_code == 200

    revoked_row = db_session.execute(
        select(RevokedToken).where(RevokedToken.jti == claims["jti"])
    ).scalar_one_or_none()
    assert revoked_row is not None

    reuse_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert reuse_resp.status_code == 401


# ---------------------------------------------------------------------------
# 6. Role-based access control (require_admin)
# ---------------------------------------------------------------------------


def test_non_admin_role_cannot_reach_admin_only_route(
    client: TestClient, db_session: Session
) -> None:
    """Non-admin user ('auditor') receives 403 on require_admin routes while admin gets 200."""
    admin, _, _ = _seed_operator(db_session)
    auditor = User(
        username="security_auditor",
        email="auditor@example.test",
        password_hash=hash_password(secrets.token_urlsafe(18)),
        role="auditor",
        is_active=True,
    )
    db_session.add(auditor)
    db_session.commit()
    db_session.refresh(auditor)

    admin_token, _, _ = create_access_token(user_id=admin.id, role="admin")
    auditor_token, _, _ = create_access_token(user_id=auditor.id, role="auditor")

    admin_resp = client.get(
        "/api/auth/admin-only",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert admin_resp.status_code == 200

    auditor_resp = client.get(
        "/api/auth/admin-only",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert auditor_resp.status_code == 403
    assert auditor_resp.json() == {"detail": "Admin privileges required"}


# ---------------------------------------------------------------------------
# 7. Rate limiting (slowapi) & brute-force lockout + Audit Logging
# ---------------------------------------------------------------------------


def test_login_temporary_lockout_after_repeated_failures(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Account locks temporarily after LOGIN_MAX_FAILED_ATTEMPTS wrong attempts."""
    monkeypatch.setenv("LOGIN_MAX_FAILED_ATTEMPTS", "3")
    monkeypatch.setenv("LOGIN_LOCKOUT_MINUTES", "15")
    monkeypatch.setenv("RATE_LIMIT_AUTH", "50/minute")
    get_settings.cache_clear()
    reset_rate_limit_and_lockout_state()

    _, username, secret_value = _seed_operator(db_session)
    app = create_app()

    with TestClient(app) as local_client:
        for _ in range(3):
            r = local_client.post(
                "/api/auth/login",
                json={"username": username, "password": secrets.token_urlsafe(16)},
            )
            assert r.status_code == 401

        locked_resp = local_client.post(
            "/api/auth/login",
            json={"username": username, "password": secret_value},
        )
        assert locked_resp.status_code == 429
        assert "locked" in locked_resp.json()["detail"].lower()


def test_login_rate_limiting_via_slowapi(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """slowapi rate limiter enforces RATE_LIMIT_AUTH on POST /api/auth/login."""
    monkeypatch.setenv("RATE_LIMIT_AUTH", "2/minute")
    monkeypatch.setenv("LOGIN_MAX_FAILED_ATTEMPTS", "20")
    get_settings.cache_clear()
    reset_rate_limit_and_lockout_state()

    _, username, secret_value = _seed_operator(db_session)
    app = create_app()

    with TestClient(app) as local_client:
        r1 = local_client.post(
            "/api/auth/login",
            json={"username": username, "password": secret_value},
        )
        r2 = local_client.post(
            "/api/auth/login",
            json={"username": username, "password": secret_value},
        )
        r3 = local_client.post(
            "/api/auth/login",
            json={"username": username, "password": secret_value},
        )
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429


def test_audit_logs_recorded_for_login_success_failure_and_logout_without_secrets(
    client: TestClient, db_session: Session
) -> None:
    """AuditLog records AUTH_LOGIN_FAILURE, AUTH_LOGIN_SUCCESS, and AUTH_LOGOUT with zero secrets."""
    _, username, secret_value = _seed_operator(db_session)
    wrong_secret = secrets.token_urlsafe(16)

    client.post(
        "/api/auth/login",
        json={"username": username, "password": wrong_secret},
    )

    ok_resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": secret_value},
    )
    token = ok_resp.json()["access_token"]

    client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )

    logs = db_session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    event_types = [log.event_type for log in logs]
    assert event_types == ["AUTH_LOGIN_FAILURE", "AUTH_LOGIN_SUCCESS", "AUTH_LOGOUT"]

    serialized_logs = json.dumps(
        [
            {
                "event_type": log.event_type,
                "reason": log.reason,
                "details": log.details,
                "sql_statement": log.sql_statement,
            }
            for log in logs
        ]
    )
    assert secret_value not in serialized_logs
    assert wrong_secret not in serialized_logs
    assert token not in serialized_logs
