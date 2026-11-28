"""Phase 2b tests: WebAuthn passkeys, enrollment codes, keep-signed-in lifetime, token_version.

A software authenticator (ECDSA P-256 via `cryptography`, CBOR via `cbor2`) produces real
WebAuthn attestation and assertion payloads, so py_webauthn performs genuine signature,
origin, RP ID, challenge and sign-count verification.
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
import struct
from typing import Any, Dict, Optional

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.bootstrap_admin import (
    enroll_passkey_bootstrap,
    main as bootstrap_cli_main,
    reset_admin_password,
    revoke_all_passkeys,
)
from app.config import Settings, get_settings
from app.main import create_app
from app.models import (
    AuditLog,
    PasskeyCredential,
    PasskeyEnrollmentCode,
    User,
    WebAuthnChallenge,
)
from app.security.jwt import create_access_token, decode_access_token
from app.security.passwords import hash_password

RP_ID = "localhost"
ORIGIN = "http://localhost:5173"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class SoftwareAuthenticator:
    """Minimal in-memory WebAuthn authenticator (none-attestation, ES256)."""

    def __init__(self) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = secrets.token_bytes(32)
        self.sign_count = 0

    def _cose_public_key(self) -> bytes:
        numbers = self.private_key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def register(self, options: Dict[str, Any], *, origin: str = ORIGIN) -> Dict[str, Any]:
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": options["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode()
        cose_key = self._cose_public_key()
        auth_data = (
            hashlib.sha256(RP_ID.encode()).digest()
            + bytes([0x01 | 0x04 | 0x40])
            + struct.pack(">I", self.sign_count)
            + bytes(16)
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + cose_key
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": _b64u(self.credential_id),
            "rawId": _b64u(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(client_data),
                "attestationObject": _b64u(attestation),
            },
            "clientExtensionResults": {},
        }

    def authenticate(
        self,
        options: Dict[str, Any],
        *,
        origin: str = ORIGIN,
        rp_id: str = RP_ID,
        counter: Optional[int] = None,
    ) -> Dict[str, Any]:
        self.sign_count = counter if counter is not None else self.sign_count + 1
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": options["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode()
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([0x01 | 0x04])
            + struct.pack(">I", self.sign_count)
        )
        signature = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "id": _b64u(self.credential_id),
            "rawId": _b64u(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64u(client_data),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(signature),
            },
            "clientExtensionResults": {},
        }


def _issue_code(db_session: Session) -> str:
    _admin, raw_code, _exp = enroll_passkey_bootstrap(db_session, username="passkey_operator")
    return raw_code


def _enroll(client: TestClient, db_session: Session) -> tuple[SoftwareAuthenticator, str]:
    code = _issue_code(db_session)
    auth = SoftwareAuthenticator()
    opts = client.post("/api/auth/passkey/register/options", json={"enrollment_code": code})
    assert opts.status_code == 200, opts.text
    attestation = auth.register(opts.json()["options"])
    verify = client.post(
        "/api/auth/passkey/register/verify",
        json={
            "enrollment_code": code,
            "challenge_id": opts.json()["challenge_id"],
            "credential": attestation,
            "label": "Test device",
        },
    )
    assert verify.status_code == 201, verify.text
    return auth, code


def _login(
    client: TestClient,
    auth: SoftwareAuthenticator,
    *,
    keep_signed_in: bool = False,
    **auth_kwargs: Any,
):
    opts = client.post("/api/auth/passkey/login/options")
    assert opts.status_code == 200, opts.text
    assertion = auth.authenticate(opts.json()["options"], **auth_kwargs)
    return client.post(
        "/api/auth/passkey/login/verify",
        json={
            "challenge_id": opts.json()["challenge_id"],
            "credential": assertion,
            "keep_signed_in": keep_signed_in,
        },
    ), opts.json()


# ---------------------------------------------------------------------------
# Schema, config, and flags
# ---------------------------------------------------------------------------


def test_passkey_credentials_table_and_columns_exist(db_session: Session) -> None:
    cols = {row[1] for row in db_session.execute(text("PRAGMA table_info(passkey_credentials)"))}
    assert {
        "id",
        "user_id",
        "credential_id",
        "public_key",
        "sign_count",
        "label",
        "created_at",
        "last_used_at",
        "revoked_at",
    }.issubset(cols)


def test_webauthn_settings_and_password_login_default_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PASSWORD_LOGIN_ENABLED", raising=False)
    s = Settings(_env_file=None)
    assert s.WEBAUTHN_RP_ID == "localhost"
    assert s.WEBAUTHN_RP_NAME == "AgentVaultX"
    assert s.WEBAUTHN_ORIGIN == "http://localhost:5173"
    assert s.PASSWORD_LOGIN_ENABLED is False


def test_keep_signed_in_days_is_capped_at_fourteen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEP_SIGNED_IN_DAYS", "30")
    assert Settings().KEEP_SIGNED_IN_DAYS == 14
    monkeypatch.setenv("KEEP_SIGNED_IN_DAYS", "7")
    assert Settings().KEEP_SIGNED_IN_DAYS == 7


def test_password_login_disabled_when_flag_false(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "false")
    get_settings.cache_clear()
    resp = client.post("/api/auth/login", json={"username": "someone", "password": "x" * 14})
    assert resp.status_code == 403
    assert client.get("/api/auth/config").json() == {
        "passkey_enabled": True,
        "password_login_enabled": False,
    }


# ---------------------------------------------------------------------------
# Enrollment code behavior
# ---------------------------------------------------------------------------


def test_enrollment_code_stored_hashed_and_single_use(
    client: TestClient, db_session: Session
) -> None:
    auth, code = _enroll(client, db_session)

    rows = db_session.execute(select(PasskeyEnrollmentCode)).scalars().all()
    assert len(rows) == 1
    assert rows[0].code_hash != code and code not in rows[0].code_hash
    assert rows[0].used_at is not None

    # Second use of the same code is rejected
    again = client.post("/api/auth/passkey/register/options", json={"enrollment_code": code})
    assert again.status_code == 401
    assert again.json() == {"detail": "Invalid, expired, or already-used enrollment code."}


def test_wrong_and_expired_enrollment_codes_rejected(
    client: TestClient, db_session: Session
) -> None:
    code = _issue_code(db_session)

    wrong = client.post(
        "/api/auth/passkey/register/options",
        json={"enrollment_code": secrets.token_urlsafe(24)},
    )
    assert wrong.status_code == 401

    row = db_session.execute(select(PasskeyEnrollmentCode)).scalar_one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()
    expired = client.post("/api/auth/passkey/register/options", json={"enrollment_code": code})
    assert expired.status_code == 401
    assert expired.json() == wrong.json()


def test_enrollment_cli_prints_code_creates_admin_without_password_prompt(
    db_session: Session, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: pytest.fail("no password prompt"))
    assert bootstrap_cli_main(["--enroll-passkey"]) == 0
    out = capsys.readouterr().out
    assert "One-Time Code" in out
    admins = db_session.execute(select(User).where(User.role == "admin")).scalars().all()
    assert len(admins) == 1
    # Re-running does not create a second admin
    assert bootstrap_cli_main(["--enroll-passkey"]) == 0
    assert len(db_session.execute(select(User).where(User.role == "admin")).scalars().all()) == 1


# ---------------------------------------------------------------------------
# Passkey login ceremony
# ---------------------------------------------------------------------------


def test_login_options_without_passkey_returns_404(
    client: TestClient, db_session: Session
) -> None:
    assert client.post("/api/auth/passkey/login/options").status_code == 404


def test_passkey_login_issues_jwt_and_me_works(
    client: TestClient, db_session: Session
) -> None:
    auth, _code = _enroll(client, db_session)
    resp, _opts = _login(client, auth)
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert "password_hash" not in me.text and "email" not in me.json()


def test_login_challenge_single_use_and_replay_rejected(
    client: TestClient, db_session: Session
) -> None:
    auth, _ = _enroll(client, db_session)
    opts = client.post("/api/auth/passkey/login/options").json()
    assertion = auth.authenticate(opts["options"])
    body = {"challenge_id": opts["challenge_id"], "credential": assertion}

    assert client.post("/api/auth/passkey/login/verify", json=body).status_code == 200
    replay = client.post("/api/auth/passkey/login/verify", json=body)
    assert replay.status_code == 401
    assert replay.json() == {"detail": "Passkey authentication failed."}
    assert db_session.execute(select(WebAuthnChallenge)).scalars().all() == []


def test_login_challenge_expires(client: TestClient, db_session: Session) -> None:
    auth, _ = _enroll(client, db_session)
    opts = client.post("/api/auth/passkey/login/options").json()
    row = db_session.execute(select(WebAuthnChallenge)).scalar_one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()
    resp = client.post(
        "/api/auth/passkey/login/verify",
        json={
            "challenge_id": opts["challenge_id"],
            "credential": auth.authenticate(opts["options"]),
        },
    )
    assert resp.status_code == 401


def test_tampered_wrong_origin_and_wrong_rp_rejected_with_one_generic_error(
    client: TestClient, db_session: Session
) -> None:
    auth, _ = _enroll(client, db_session)

    # Wrong origin
    bad_origin, _ = _login(client, auth, origin="https://evil.example")
    # Wrong RP ID (authenticator data hashed for another RP)
    bad_rp, _ = _login(client, auth, rp_id="evil.example")
    # Tampered signature
    opts = client.post("/api/auth/passkey/login/options").json()
    assertion = auth.authenticate(opts["options"])
    sig = bytearray(_b64u_decode(assertion["response"]["signature"]))
    sig[-1] ^= 0xFF
    assertion["response"]["signature"] = _b64u(bytes(sig))
    tampered = client.post(
        "/api/auth/passkey/login/verify",
        json={"challenge_id": opts["challenge_id"], "credential": assertion},
    )

    for resp in (bad_origin, bad_rp, tampered):
        assert resp.status_code == 401
        assert resp.json() == {"detail": "Passkey authentication failed."}


def test_sign_count_rollback_rejected(client: TestClient, db_session: Session) -> None:
    auth, _ = _enroll(client, db_session)
    ok, _ = _login(client, auth, counter=5)
    assert ok.status_code == 200
    stale, _ = _login(client, auth, counter=3)
    assert stale.status_code == 401


def test_revoked_passkey_rejected_and_old_tokens_invalidated(
    client: TestClient, db_session: Session
) -> None:
    auth, _ = _enroll(client, db_session)
    resp, _ = _login(client, auth)
    token = resp.json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    assert revoke_all_passkeys(db_session) == 1

    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert client.post("/api/auth/passkey/login/options").status_code == 404
    cred = db_session.execute(select(PasskeyCredential)).scalar_one()
    assert cred.revoked_at is not None


def test_passkey_failures_lock_account_temporarily(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LOGIN_MAX_FAILED_ATTEMPTS", "2")
    get_settings.cache_clear()
    auth, _ = _enroll(client, db_session)
    for _ in range(2):
        r, _ = _login(client, auth, origin="https://evil.example")
        assert r.status_code == 401
    locked = client.post("/api/auth/passkey/login/options")
    assert locked.status_code == 429


def test_passkey_audit_rows_contain_no_secrets(
    client: TestClient, db_session: Session
) -> None:
    auth, code = _enroll(client, db_session)
    bad, _ = _login(client, auth, origin="https://evil.example")
    assert bad.status_code == 401
    ok, opts = _login(client, auth)
    token = ok.json()["access_token"]

    events = [r.event_type for r in db_session.execute(select(AuditLog)).scalars().all()]
    for expected in (
        "PASSKEY_ENROLLMENT_CODE_ISSUED",
        "PASSKEY_ENROLLED",
        "PASSKEY_LOGIN_FAILURE",
        "PASSKEY_LOGIN_SUCCESS",
    ):
        assert expected in events

    cred = db_session.execute(select(PasskeyCredential)).scalar_one()
    blob = json.dumps(
        [
            {"r": r.reason, "d": r.details, "s": r.sql_statement}
            for r in db_session.execute(select(AuditLog)).scalars().all()
        ]
    )
    for secret in (code, token, opts["options"]["challenge"], cred.public_key):
        assert secret not in blob


# ---------------------------------------------------------------------------
# Keep me signed in lifetime & token_version
# ---------------------------------------------------------------------------


def _lifetime_seconds(token: str) -> int:
    claims = decode_access_token(token)
    return int(claims["exp"]) - int(claims["iat"])


def test_short_token_without_keep_signed_in_and_longer_with_it(
    client: TestClient, db_session: Session
) -> None:
    auth, _ = _enroll(client, db_session)

    short, _ = _login(client, auth, keep_signed_in=False)
    long_, _ = _login(client, auth, keep_signed_in=True)
    short_s = _lifetime_seconds(short.json()["access_token"])
    long_s = _lifetime_seconds(long_.json()["access_token"])

    assert short_s == 60 * 60
    assert long_s == 7 * 24 * 60 * 60
    assert long_s > short_s
    assert abs(long_.json()["expires_in"] - long_s) <= 5


def test_keep_signed_in_lifetime_never_exceeds_fourteen_days(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEP_SIGNED_IN_DAYS", "90")
    get_settings.cache_clear()
    token, _jti, _exp = create_access_token(user_id=1, role="admin", keep_signed_in=True)
    assert _lifetime_seconds(token) == 14 * 24 * 60 * 60


def test_password_login_keep_signed_in_flag(client: TestClient, db_session: Session) -> None:
    username = f"op_{secrets.token_hex(4)}"
    secret_value = secrets.token_urlsafe(18)
    db_session.add(
        User(
            username=username,
            email=f"{username}@example.test",
            password_hash=hash_password(secret_value),
            role="admin",
        )
    )
    db_session.commit()

    plain = client.post("/api/auth/login", json={"username": username, "password": secret_value})
    kept = client.post(
        "/api/auth/login",
        json={"username": username, "password": secret_value, "keep_signed_in": True},
    )
    assert _lifetime_seconds(plain.json()["access_token"]) == 3600
    assert _lifetime_seconds(kept.json()["access_token"]) == 7 * 24 * 3600


def test_password_change_invalidates_every_existing_token(
    client: TestClient, db_session: Session
) -> None:
    username = f"op_{secrets.token_hex(4)}"
    secret_value = secrets.token_urlsafe(18)
    admin = User(
        username=username,
        email=f"{username}@example.test",
        password_hash=hash_password(secret_value),
        role="admin",
    )
    db_session.add(admin)
    db_session.commit()

    tokens = [
        client.post(
            "/api/auth/login",
            json={"username": username, "password": secret_value, "keep_signed_in": flag},
        ).json()["access_token"]
        for flag in (False, True)
    ]
    for t in tokens:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 200

    reset_admin_password(db_session, new_password=secrets.token_urlsafe(18))

    for t in tokens:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401
