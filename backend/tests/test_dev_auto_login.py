"""Tests for development-only loopback auto-login (POST /api/auth/dev-login & GET /api/auth/methods)."""

import secrets

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.main import create_app
from app.models import AuditLog, User
from app.security.jwt import decode_access_token
from app.security.passwords import hash_password


def _seed_single_admin(db_session: Session, *, is_active: bool = True) -> User:
    username = f"dev_admin_{secrets.token_hex(4)}"
    secret_value = secrets.token_urlsafe(18)
    admin = User(
        username=username,
        email=f"{username}@local.invalid",
        password_hash=hash_password(secret_value),
        role="admin",
        is_active=is_active,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


@pytest.mark.parametrize("non_dev_env", ["production", "staging", "testing", "dev"])
def test_startup_guard_refuses_dev_auto_login_outside_development(
    monkeypatch: pytest.MonkeyPatch,
    non_dev_env: str,
) -> None:
    """App refuses to start when DEV_AUTO_LOGIN=true while APP_ENV is not 'development'."""
    monkeypatch.setenv("APP_ENV", non_dev_env)
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    monkeypatch.setenv(
        "SECRET_KEY",
        "strong_production_grade_jwt_signing_key_with_64_chars_0123456789ab",
    )
    monkeypatch.setenv(
        "ENCRYPTION_KEY",
        "c3Ryb25nX3Byb2R1Y3Rpb25fZ3JhZGVfZmVybmV0X2tleV8zMl9ieXRlc18=",
    )
    get_settings.cache_clear()

    with pytest.raises(ValidationError, match="DEV_AUTO_LOGIN"):
        Settings()

    with pytest.raises(ValidationError, match="DEV_AUTO_LOGIN"):
        create_app()


def test_dev_login_default_false_and_404_when_disabled(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEV_AUTO_LOGIN defaults to false and POST /api/auth/dev-login returns 404 when disabled."""
    monkeypatch.delenv("DEV_AUTO_LOGIN", raising=False)
    loaded = Settings(_env_file=None)
    assert loaded.DEV_AUTO_LOGIN is False

    monkeypatch.setenv("DEV_AUTO_LOGIN", "false")
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "false")
    get_settings.cache_clear()

    _seed_single_admin(db_session)

    methods_resp = client.get("/api/auth/methods")
    assert methods_resp.status_code == 200
    assert methods_resp.json() == {"dev_login": False, "password": False}

    resp = client.post("/api/auth/dev-login")
    assert resp.status_code == 404


def test_dev_login_returns_404_when_app_env_not_development(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even if settings are mutated at runtime, dev-login and methods return 404 / false outside development."""
    _seed_single_admin(db_session)
    app = create_app()

    non_dev_settings = Settings.model_construct(
        APP_NAME="AgentVaultX",
        APP_ENV="production",
        DEV_AUTO_LOGIN=True,
        PASSWORD_LOGIN_ENABLED=True,
    )
    monkeypatch.setattr("app.routes.auth.get_settings", lambda: non_dev_settings)

    with TestClient(app, client=("127.0.0.1", 50000)) as local_client:
        assert local_client.get("/api/auth/methods").json() == {
            "dev_login": False,
            "password": True,
        }
        assert local_client.post("/api/auth/dev-login").status_code == 404


@pytest.mark.parametrize("remote_host", ["203.0.113.25", "10.0.0.15", "testclient"])
def test_dev_login_returns_404_when_client_not_loopback(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    remote_host: str,
) -> None:
    """POST /api/auth/dev-login returns 404 and methods reports dev_login=false for non-loopback clients."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "false")
    get_settings.cache_clear()

    _seed_single_admin(db_session)
    app = create_app()

    with TestClient(app, client=(remote_host, 50000)) as remote_client:
        assert remote_client.get("/api/auth/methods").json() == {
            "dev_login": False,
            "password": False,
        }
        assert remote_client.post("/api/auth/dev-login").status_code == 404


@pytest.mark.parametrize("xff_value", ["203.0.113.99", "127.0.0.1", "::1", ""])
def test_dev_login_returns_404_when_x_forwarded_for_header_present(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    xff_value: str,
) -> None:
    """Any X-Forwarded-For header causes dev-login to return 404 and methods.dev_login to be false."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "true")
    get_settings.cache_clear()

    _seed_single_admin(db_session)
    app = create_app()

    with TestClient(app, client=("127.0.0.1", 50000)) as local_client:
        headers = {"X-Forwarded-For": xff_value}
        assert local_client.get("/api/auth/methods", headers=headers).json() == {
            "dev_login": False,
            "password": True,
        }
        assert local_client.post("/api/auth/dev-login", headers=headers).status_code == 404


def test_dev_login_no_admin_never_creates_user_and_mentions_bootstrap(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When no admin exists, dev-login never creates a user and tells the operator to run bootstrap_admin."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app, client=("127.0.0.1", 50000)) as local_client:
        resp = local_client.post("/api/auth/dev-login")
        assert resp.status_code == 409
        assert "python -m app.bootstrap_admin" in resp.json()["detail"]

    users_in_db = db_session.execute(select(User)).scalars().all()
    assert users_in_db == []


@pytest.mark.parametrize("loopback_ip", ["127.0.0.1", "::1"])
def test_dev_login_issues_valid_jwt_passes_me_writes_audit_row_and_rejects_credentials_in_body(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    loopback_ip: str,
) -> None:
    """When allowed on IPv4/IPv6 loopback, dev-login issues standard JWT, passes /me, and writes DEV_AUTO_LOGIN audit row."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "false")
    get_settings.cache_clear()

    admin = _seed_single_admin(db_session)
    app = create_app()

    with TestClient(app, client=(loopback_ip, 50000)) as local_client:
        methods = local_client.get("/api/auth/methods")
        assert methods.status_code == 200
        assert methods.json() == {"dev_login": True, "password": False}

        # Never accepts username or password in request body
        cred_attempt = local_client.post(
            "/api/auth/dev-login",
            json={"username": admin.username, "password": secrets.token_urlsafe(16)},
        )
        assert cred_attempt.status_code == 422

        # Succeeds with empty body or empty JSON object {}
        login_resp = local_client.post("/api/auth/dev-login", json={})
        assert login_resp.status_code == 200
        token_body = login_resp.json()
        assert token_body["token_type"] == "bearer"
        assert 3500 <= token_body["expires_in"] <= 3600

        access_token = token_body["access_token"]
        claims = decode_access_token(access_token)
        assert claims["sub"] == str(admin.id)
        assert claims["role"] == "admin"
        assert int(claims["exp"]) - int(claims["iat"]) == 3600

        # JWT passes GET /api/auth/me
        me_resp = local_client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_resp.status_code == 200
        assert me_resp.json()["id"] == admin.id
        assert me_resp.json()["username"] == admin.username

        # No extra user created
        all_users = db_session.execute(select(User)).scalars().all()
        assert len(all_users) == 1

        # Audit log row DEV_AUTO_LOGIN written without leaking token
        audit_rows = (
            db_session.execute(
                select(AuditLog).where(AuditLog.event_type == "DEV_AUTO_LOGIN")
            )
            .scalars()
            .all()
        )
        assert len(audit_rows) == 1
        assert audit_rows[0].user_id == admin.id
        assert audit_rows[0].ip_address == loopback_ip
        assert access_token not in str(audit_rows[0].details)

        # Logout revokes the dev-login JWT
        logout_resp = local_client.post(
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert logout_resp.status_code == 200
        after_logout = local_client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert after_logout.status_code == 401


def test_protected_routes_still_require_jwt_even_when_dev_auto_login_enabled(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enabling DEV_AUTO_LOGIN never bypasses Bearer JWT enforcement on protected endpoints."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "true")
    get_settings.cache_clear()

    _seed_single_admin(db_session)
    app = create_app()

    protected_calls = [
        ("GET", "/api/auth/me"),
        ("POST", "/api/auth/logout"),
        ("GET", "/api/auth/admin-only"),
        ("GET", "/api/databases"),
        ("POST", "/api/databases"),
        ("POST", "/api/databases/test"),
        ("DELETE", "/api/databases/1"),
        ("GET", "/api/policies"),
        ("POST", "/api/policies"),
        ("PUT", "/api/policies/1"),
        ("DELETE", "/api/policies/1"),
    ]

    with TestClient(app, client=("127.0.0.1", 50000)) as local_client:
        for method, path in protected_calls:
            kwargs = {"json": {}} if method in ("POST", "PUT") else {}
            resp = local_client.request(method, path, **kwargs)
            assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}"
