"""Phase 3 test suite: Demo delivery database volumes, idempotent recreation, FK check, fake-data verification, encryption, and /api/databases."""

import json
from pathlib import Path
import re
import secrets
import sys

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.config import Settings, get_settings  # noqa: E402
from app.database import Base, build_engine  # noqa: E402
from app.domain_config import (  # noqa: E402
    DEMO_ALL_TABLES,
    SENSITIVE_TABLES,
    is_sensitive_table,
)
from app.models import AuditLog, DatabaseConnection, User  # noqa: E402
from app.models.demo_models import (  # noqa: E402
    Customer,
    DEMO_SENSITIVE_TABLES,
    DEMO_TABLES,
    Driver,
    Inventory,
    Order,
    Payment,
    Product,
)
from app.security.encryption import (  # noqa: E402
    EncryptionError,
    decrypt_connection_url,
    encrypt_connection_url,
)
from app.security.jwt import create_access_token  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from demo.seed_delivery_db import resolve_demo_database_url, seed_demo_database  # noqa: E402


def _create_admin_and_token(db_session: Session) -> tuple[User, str]:
    admin = User(
        username="phase3_operator",
        email="phase3_operator@example.test",
        password_hash=hash_password(secrets.token_urlsafe(18)),
        role="admin",
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    token, _, _ = create_access_token(user_id=admin.id, role="admin")
    return admin, token


# ---------------------------------------------------------------------------
# 1. Sensitive-table central config module
# ---------------------------------------------------------------------------


def test_sensitive_tables_central_config_module() -> None:
    """SENSITIVE_TABLES and DEMO_ALL_TABLES are defined centrally in app.domain_config."""
    assert SENSITIVE_TABLES == frozenset({"customers", "payments", "drivers"})
    assert DEMO_ALL_TABLES == frozenset(
        {
            "customers",
            "orders",
            "order_items",
            "products",
            "inventory",
            "shipments",
            "drivers",
            "payments",
            "refunds",
        }
    )
    assert is_sensitive_table("customers") is True
    assert is_sensitive_table("PAYMENTS") is True
    assert is_sensitive_table("drivers") is True
    assert is_sensitive_table("orders") is False
    assert is_sensitive_table("orders", extra_sensitive_tables=["orders"]) is True


# ---------------------------------------------------------------------------
# 2. Demo delivery database volumes, idempotent recreation, FK check & fake PII
# ---------------------------------------------------------------------------


def test_seed_demo_database_volumes_and_idempotent_file_recreation(
    tmp_path: Path,
) -> None:
    """seed_delivery_db creates all 9 tables with ~50 customers, ~200 orders, ~30 products, ~20 drivers, and recreates the file idempotently."""
    demo_file = tmp_path / "delivery_demo_volumes.db"
    demo_url = f"sqlite:///{demo_file}"

    first_counts = seed_demo_database(demo_url)
    assert set(first_counts.keys()) == set(DEMO_ALL_TABLES)
    assert first_counts["customers"] == 50
    assert first_counts["products"] == 30
    assert first_counts["inventory"] == 30
    assert first_counts["drivers"] == 20
    assert first_counts["orders"] == 200
    assert first_counts["order_items"] >= 200
    assert first_counts["shipments"] >= 150
    assert first_counts["payments"] == 200
    assert first_counts["refunds"] >= 20

    # Mutate the demo DB, then re-run seed_demo_database to verify it recreates the file cleanly
    engine = build_engine(demo_url)
    try:
        SessionLocal = sessionmaker(bind=engine)
        with SessionLocal() as session:
            session.add(
                Product(
                    sku="AVX-EXTRA-999",
                    name="Extra Temporary Product",
                    category="office",
                    unit_price=12.00,
                )
            )
            session.commit()
    finally:
        engine.dispose()

    second_counts = seed_demo_database(demo_url)
    assert second_counts == first_counts


def test_demo_database_foreign_key_check_and_constraints(tmp_path: Path) -> None:
    """PRAGMA foreign_key_check reports zero violations across all 9 seeded tables and constraints are enforced."""
    demo_url = f"sqlite:///{tmp_path / 'fk_integrity_demo.db'}"
    seed_demo_database(demo_url)

    engine = build_engine(demo_url)
    try:
        inspector = inspect(engine)
        assert set(inspector.get_table_names()) == set(DEMO_ALL_TABLES)

        # Ensure indexes exist on key foreign keys and lookup columns
        order_indexes = {idx["name"] for idx in inspector.get_indexes("orders")}
        assert {"ix_orders_customer_id", "ix_orders_order_status"}.issubset(order_indexes)

        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
            fk_violations = conn.execute(text("PRAGMA foreign_key_check")).fetchall()
            assert fk_violations == []

        SessionLocal = sessionmaker(bind=engine)
        with SessionLocal() as session:
            # Orphan order referencing missing customer_id fails FK
            session.add(
                Order(
                    customer_id=999999,
                    order_status="pending",
                    total_amount=25.0,
                    shipping_address="100 Sandbox Demo Blvd, Fakeville",
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()

            # Negative inventory quantity fails CHECK constraint
            first_inv = session.execute(select(Inventory)).scalars().first()
            assert first_inv is not None
            first_inv.quantity_on_hand = -5
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()
    finally:
        engine.dispose()


def test_demo_database_contains_no_real_looking_personal_data(tmp_path: Path) -> None:
    """Verify every customer, driver, and payment record uses unmistakably synthetic, non-personal test identifiers."""
    demo_url = f"sqlite:///{tmp_path / 'synthetic_pii_check.db'}"
    seed_demo_database(demo_url)

    real_email_domains = {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "icloud.com",
        "protonmail.com",
        "aol.com",
    }
    pan_pattern = re.compile(r"\b\d{13,19}\b")
    ssn_pattern = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

    engine = build_engine(demo_url)
    try:
        SessionLocal = sessionmaker(bind=engine)
        with SessionLocal() as session:
            customers = session.execute(select(Customer)).scalars().all()
            assert len(customers) == 50
            for cust in customers:
                assert re.fullmatch(r"Synthetic Customer \d{3}", cust.full_name)
                assert cust.email.endswith("@example.test")
                domain = cust.email.split("@", 1)[1].lower()
                assert domain not in real_email_domains
                assert re.fullmatch(r"\+1-555-01\d{2}", cust.phone)
                assert "Sandbox Demo Blvd" in cust.delivery_address
                assert not ssn_pattern.search(cust.delivery_address)

            drivers = session.execute(select(Driver)).scalars().all()
            assert len(drivers) == 20
            for drv in drivers:
                assert re.fullmatch(r"Synthetic Driver \d{3}", drv.full_name)
                assert re.fullmatch(r"\+1-555-02\d{2}", drv.phone)
                assert drv.license_number.startswith("FAKE-DL-")
                assert drv.vehicle_plate.startswith("TEST-VAN-")

            payments = session.execute(select(Payment)).scalars().all()
            assert len(payments) == 200
            for pay in payments:
                assert pay.transaction_ref.startswith("TXN-FAKE-")
                assert pay.card_last4 in (None, "0000")
                assert not pan_pattern.search(pay.transaction_ref)
    finally:
        engine.dispose()


def test_seed_demo_database_never_touches_metadata_db(
    temp_db_engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """seed_demo_database leaves agentvaultx_meta.db untouched and refuses if pointed at DATABASE_URL."""
    meta_tables_before = set(inspect(temp_db_engine).get_table_names())

    demo_url = f"sqlite:///{tmp_path / 'safe_separate_demo.db'}"
    seed_demo_database(demo_url)

    meta_tables_after = set(inspect(temp_db_engine).get_table_names())
    assert meta_tables_after == meta_tables_before
    assert meta_tables_after.isdisjoint(DEMO_ALL_TABLES)

    # Attempting to pass metadata DATABASE_URL to seed_demo_database must raise RuntimeError
    meta_url = get_settings().DATABASE_URL
    with pytest.raises(RuntimeError, match="Refusing to seed"):
        seed_demo_database(meta_url)

    # Missing DEMO_DATABASE_URL without explicit URL must also fail cleanly
    monkeypatch.delenv("DEMO_DATABASE_URL", raising=False)
    monkeypatch.setattr("demo.seed_delivery_db.load_dotenv", lambda *_args, **_kwargs: False)
    with pytest.raises(RuntimeError, match="DEMO_DATABASE_URL"):
        resolve_demo_database_url(None)


# ---------------------------------------------------------------------------
# 3. Fernet Encryption & /api/databases Routes
# ---------------------------------------------------------------------------


def test_fernet_connection_url_encryption_roundtrip_and_wrong_key_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """encrypt_connection_url hides plaintext credentials and fails decryption under a wrong key."""
    secret_url = "postgresql://db_user:SuperSecretDbPass!@db.internal.local:5432/delivery_prod"
    ciphertext = encrypt_connection_url(secret_url)

    assert ciphertext != secret_url
    assert "SuperSecretDbPass" not in ciphertext
    assert "db.internal.local" not in ciphertext
    assert decrypt_connection_url(ciphertext) == secret_url

    monkeypatch.setenv("ENCRYPTION_KEY", "different_encryption_secret_key_0123456789abcdef")
    get_settings.cache_clear()
    with pytest.raises(EncryptionError):
        decrypt_connection_url(ciphertext)


def test_production_mode_rejects_placeholder_encryption_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Outside development mode, Settings refuses placeholder ENCRYPTION_KEY."""
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "SECRET_KEY", "strong_production_jwt_signing_key_0123456789abcdef012345"
    )
    monkeypatch.setenv(
        "ENCRYPTION_KEY", "PLACEHOLDER_REPLACE_WITH_32_URLSAFE_BASE64_FERNET_KEY"
    )
    get_settings.cache_clear()

    with pytest.raises(ValidationError, match="ENCRYPTION_KEY"):
        Settings()


def test_databases_routes_require_admin_and_never_leak_credentials(
    client: TestClient, db_session: Session, tmp_path: Path
) -> None:
    """/api/databases routes require admin role, encrypt URLs, test connectivity, and never leak credentials."""
    assert client.get("/api/databases").status_code == 401

    _, admin_token = _create_admin_and_token(db_session)
    headers = {"Authorization": f"Bearer {admin_token}"}

    demo_db_path = tmp_path / "secret_delivery_target.db"
    demo_url = f"sqlite:///{demo_db_path}"
    seed_demo_database(demo_url)

    create_resp = client.post(
        "/api/databases",
        headers=headers,
        json={
            "name": "delivery-demo",
            "description": "Amazon-style online delivery demo database",
            "database_type": "sqlite",
            "connection_url": demo_url,
            "sensitive_tables": list(DEMO_SENSITIVE_TABLES),
        },
    )
    assert create_resp.status_code == 201
    created_body = create_resp.json()
    db_id = created_body["id"]
    assert set(created_body["sensitive_tables"]) == set(SENSITIVE_TABLES)
    assert "connection_url" not in created_body
    assert "encrypted_connection_url" not in created_body
    assert "secret_delivery_target.db" not in create_resp.text

    stored_row = db_session.execute(
        select(DatabaseConnection).where(DatabaseConnection.id == db_id)
    ).scalar_one()
    assert stored_row.encrypted_connection_url != demo_url
    assert decrypt_connection_url(stored_row.encrypted_connection_url) == demo_url

    test_resp = client.post(
        "/api/databases/test",
        headers=headers,
        json={"database_connection_id": db_id},
    )
    assert test_resp.status_code == 200
    assert test_resp.json()["reachable"] is True
    assert set(test_resp.json()["tables_detected"]) == set(DEMO_TABLES)

    del_resp = client.delete(f"/api/databases/{db_id}", headers=headers)
    assert del_resp.status_code == 200
    assert demo_db_path.exists()

    logs = db_session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    serialized_logs = json.dumps([log.details for log in logs])
    assert "secret_delivery_target.db" not in serialized_logs
