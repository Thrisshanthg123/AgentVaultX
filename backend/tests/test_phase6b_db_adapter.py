"""Phase 6B test suite: Hardened DB execution adapter (`backend/app/services/db_adapter.py`).

All tests run strictly against temporary copies of the seeded demo database (`tmp_path`),
and read-immutability tests verify SHA-256 byte identity before and after read queries.
"""

import hashlib
from pathlib import Path
import shutil
import sqlite3
import sys
import time
from typing import List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.config import BACKEND_DIR  # noqa: E402
from app.services.db_adapter import (  # noqa: E402
    AuthorizerDeniedError,
    DatabaseExecutionError,
    ExecutionPolicyContext,
    IntegrityConstraintError,
    ParameterBindingError,
    PostgresQueryExecutionAdapter,
    QueryTimeoutError,
    ReadOnlyViolationError,
    SQLiteQueryExecutionAdapter,
    execute_parameterized_query,
    get_query_execution_adapter,
)
from demo.seed_delivery_db import seed_demo_database  # noqa: E402


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.fixture(scope="module")
def seeded_demo_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Seed one canonical temporary demo DB once per module and copy per test."""
    base_dir = tmp_path_factory.mktemp("phase6b_demo_template")
    db_file = base_dir / "template_delivery_demo.db"
    seed_demo_database(f"sqlite:///{db_file}")
    return db_file


@pytest.fixture()
def temp_demo_db(tmp_path: Path, seeded_demo_template: Path) -> tuple[Path, str]:
    """Return `(copied_db_path, sqlite_url)` for an isolated per-test copy of the demo DB."""
    copied = tmp_path / "isolated_delivery_demo_copy.db"
    shutil.copy2(seeded_demo_template, copied)
    return copied, f"sqlite:///{copied}"


# ---------------------------------------------------------------------------
# 1. Separate sqlite3 Connection Per Call, Structured Result & Parameterized Queries
# ---------------------------------------------------------------------------


def test_separate_sqlite3_connection_per_call_and_structured_outputs(
    temp_demo_db: tuple[Path, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every execution opens a fresh sqlite3 connection, closes it, and returns rows, columns, rows_affected, and duration."""
    _db_path, db_url = temp_demo_db
    real_connect = sqlite3.connect
    opened_connections: List[int] = []

    def _tracking_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        opened_connections.append(id(conn))
        return conn

    monkeypatch.setattr("app.services.db_adapter.sqlite3.connect", _tracking_connect)

    res1 = execute_parameterized_query(
        db_url,
        "SELECT id, order_status, total_amount FROM orders WHERE id = ?",
        [1],
        allowed_operations={"SELECT"},
        allowed_tables={"orders"},
        read_only=True,
    )
    res2 = execute_parameterized_query(
        db_url,
        "SELECT id, sku, unit_price FROM products WHERE id = :pid",
        {"pid": 2},
        allowed_operations={"SELECT"},
        allowed_tables={"products"},
        read_only=True,
    )

    assert len(opened_connections) == 2
    assert len(res1.rows) == 1
    assert res1.columns == ["id", "order_status", "total_amount"]
    assert res1.rows[0]["id"] == 1
    assert res1.rows_affected == 0
    assert res1.duration >= 0.0
    assert res1.duration_ms >= 0.0
    assert res1.truncated is False

    assert len(res2.rows) == 1
    assert res2.columns == ["id", "sku", "unit_price"]
    assert res2.rows[0]["id"] == 2

    # Allowed write on temporary copy updates rows_affected accurately
    upd = execute_parameterized_query(
        db_url,
        "UPDATE inventory SET quantity_on_hand = ? WHERE product_id = ?",
        [77, 1],
        allowed_operations={"UPDATE"},
        allowed_tables={"inventory"},
        read_only=False,
    )
    assert upd.rows == []
    assert upd.columns == []
    assert upd.rows_affected == 1
    assert upd.duration >= 0.0


# ---------------------------------------------------------------------------
# 2. sqlite3 set_authorizer Denies Disallowed Operations, Tables & Functions
# ---------------------------------------------------------------------------


def test_authorizer_blocks_disallowed_operations_tables_and_functions(
    temp_demo_db: tuple[Path, str],
) -> None:
    """set_authorizer blocks operations, tables, denied_tables, and SQL functions not permitted by policy."""
    db_path, db_url = temp_demo_db
    digest_before = _sha256_file(db_path)

    # 1. Policy allows SELECT on orders -> UPDATE on orders is blocked by authorizer
    with pytest.raises(AuthorizerDeniedError) as exc_upd:
        execute_parameterized_query(
            db_url,
            "UPDATE orders SET order_status = ? WHERE id = ?",
            ["SECRET_MARKER_9911", 1],
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            read_only=False,
        )
    assert exc_upd.value.code == "AUTHORIZER_DENIED"
    assert "SECRET_MARKER_9911" not in str(exc_upd.value)
    assert "UPDATE orders" not in str(exc_upd.value)

    # 2. Policy allows SELECT on orders -> DELETE on orders is blocked by authorizer
    with pytest.raises(AuthorizerDeniedError):
        execute_parameterized_query(
            db_url,
            "DELETE FROM orders WHERE id = ?",
            [1],
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            read_only=False,
        )

    # 3. Policy allows UPDATE only (no SELECT) -> SELECT is blocked by authorizer
    with pytest.raises(AuthorizerDeniedError):
        execute_parameterized_query(
            db_url,
            "SELECT id, order_status FROM orders WHERE id = ?",
            [1],
            allowed_operations={"UPDATE"},
            allowed_tables={"orders"},
            read_only=True,
        )

    # 4. Policy allows SELECT on orders -> reading sensitive `customers` table is blocked by authorizer
    with pytest.raises(AuthorizerDeniedError) as exc_tbl:
        execute_parameterized_query(
            db_url,
            "SELECT id, email FROM customers WHERE id = ?",
            [1],
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            read_only=True,
        )
    assert "customers" not in str(exc_tbl.value)

    # 5. Wildcard allowed_tables="*" with denied_tables={"customers", "payments", "drivers"} blocks customers
    with pytest.raises(AuthorizerDeniedError):
        execute_parameterized_query(
            db_url,
            "SELECT o.id, c.full_name FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = ?",
            [1],
            allowed_operations={"SELECT"},
            allowed_tables={"*"},
            denied_tables={"customers", "payments", "drivers"},
            read_only=True,
        )

    # 6. Function not in context.allowed_functions is blocked by authorizer
    adapter = SQLiteQueryExecutionAdapter()
    no_func_ctx = ExecutionPolicyContext.create(
        allowed_operations={"SELECT"},
        allowed_tables={"orders"},
        allowed_functions=frozenset(),
        read_only=True,
    )
    with pytest.raises(AuthorizerDeniedError):
        adapter.execute_query(
            db_url,
            "SELECT UPPER(order_status) FROM orders WHERE id = ?",
            [1],
            context=no_func_ctx,
        )

    assert _sha256_file(db_path) == digest_before


# ---------------------------------------------------------------------------
# 3. PRAGMA query_only=ON Blocks Writes & PRAGMA foreign_keys=ON Enforces FKs
# ---------------------------------------------------------------------------


def test_pragma_query_only_blocks_writes_and_foreign_keys_enforced(
    temp_demo_db: tuple[Path, str],
) -> None:
    """Even if allowed_operations includes write ops, PRAGMA query_only=ON blocks writes on read_only=True."""
    db_path, db_url = temp_demo_db
    digest_before = _sha256_file(db_path)

    for sql, params in [
        ("UPDATE orders SET order_status = ? WHERE id = ?", ["cancelled", 1]),
        (
            "INSERT INTO products (sku, name, category, unit_price, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ["SKU-RO-999", "ReadOnly Test Item", "grocery", 9.99, 1, "2026-11-29T10:00:00Z"],
        ),
        ("DELETE FROM inventory WHERE product_id = ?", [1]),
    ]:
        with pytest.raises(ReadOnlyViolationError) as exc_ro:
            execute_parameterized_query(
                db_url,
                sql,
                params,
                allowed_operations={"SELECT", "INSERT", "UPDATE", "DELETE"},
                allowed_tables={"orders", "products", "inventory"},
                read_only=True,
            )
        assert exc_ro.value.code == "READ_ONLY_VIOLATION"
        assert sql not in str(exc_ro.value)

    # Temp DB file unchanged after blocked write attempts
    assert _sha256_file(db_path) == digest_before

    # PRAGMA foreign_keys=ON rejects orphan foreign key on write-enabled temp copy
    with pytest.raises(IntegrityConstraintError) as exc_fk:
        execute_parameterized_query(
            db_url,
            "INSERT INTO inventory (product_id, warehouse_code, quantity_on_hand, reorder_threshold, updated_at) VALUES (?, ?, ?, ?, ?)",
            [999999, "WH-WEST-1", 10, 5, "2026-11-29T10:00:00Z"],
            allowed_operations={"INSERT"},
            allowed_tables={"inventory", "products"},
            read_only=False,
        )
    assert exc_fk.value.code == "INTEGRITY_CONSTRAINT_VIOLATION"
    assert "invalid_fk_order" not in str(exc_fk.value)


# ---------------------------------------------------------------------------
# 4. Progress-Handler Timeout & Row Limit Enforcement
# ---------------------------------------------------------------------------


def test_progress_handler_timeout_aborts_long_running_query(
    temp_demo_db: tuple[Path, str],
) -> None:
    """set_progress_handler aborts an expensive multi-join query when timeout_seconds expires."""
    _db_path, db_url = temp_demo_db

    heavy_sql = (
        "SELECT COUNT(*) AS total "
        "FROM orders o1 "
        "JOIN orders o2 ON o1.id >= o2.id "
        "JOIN orders o3 ON o1.id >= o3.id "
        "JOIN orders o4 ON o1.id >= o4.id"
    )

    started = time.perf_counter()
    with pytest.raises(QueryTimeoutError) as exc_timeout:
        execute_parameterized_query(
            db_url,
            heavy_sql,
            None,
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            read_only=True,
            timeout_seconds=0.03,
        )
    elapsed = time.perf_counter() - started

    assert exc_timeout.value.code == "QUERY_TIMEOUT"
    assert elapsed < 2.0
    assert "JOIN orders" not in str(exc_timeout.value)


def test_row_limit_caps_returned_rows_and_sets_truncated_flag(
    temp_demo_db: tuple[Path, str],
) -> None:
    """max_rows caps fetched rows using fetchmany and sets truncated=True only when rows exceed max_rows."""
    _db_path, db_url = temp_demo_db

    limited = execute_parameterized_query(
        db_url,
        "SELECT id, order_status FROM orders",
        None,
        allowed_operations={"SELECT"},
        allowed_tables={"orders"},
        read_only=True,
        max_rows=15,
    )
    assert len(limited.rows) == 15
    assert limited.truncated is True
    assert limited.columns == ["id", "order_status"]
    assert limited.rows_affected == 0

    full = execute_parameterized_query(
        db_url,
        "SELECT id, order_status FROM orders",
        None,
        allowed_operations={"SELECT"},
        allowed_tables={"orders"},
        read_only=True,
        max_rows=500,
    )
    assert len(full.rows) == 200
    assert full.truncated is False


# ---------------------------------------------------------------------------
# 5. Parameterization Enforcement, Error Sanitization & database_type Abstraction
# ---------------------------------------------------------------------------


def test_parameterized_queries_only_no_sql_or_stack_trace_leakage_and_adapter_abstraction(
    temp_demo_db: tuple[Path, str],
) -> None:
    """Unparameterized literals, stacked SQL, and non-SQLite schemes fail safely without echoing SQL or stack traces."""
    _db_path, db_url = temp_demo_db

    with pytest.raises(ParameterBindingError) as exc_lit:
        execute_parameterized_query(
            db_url,
            "SELECT id FROM orders WHERE order_status = 'INLINE_SECRET_LITERAL_7788'",
            None,
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
        )
    assert "INLINE_SECRET_LITERAL_7788" not in str(exc_lit.value)
    assert "Traceback" not in str(exc_lit.value)
    assert exc_lit.value.__cause__ is None

    with pytest.raises(DatabaseExecutionError) as exc_ddl:
        execute_parameterized_query(
            db_url,
            "DROP TABLE secret_orders_table_4455",
            None,
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
        )
    assert "secret_orders_table_4455" not in str(exc_ddl.value)
    assert "Traceback" not in str(exc_ddl.value)

    # database_type abstraction supports sqlite and registers postgresql stub cleanly
    assert isinstance(get_query_execution_adapter("sqlite"), SQLiteQueryExecutionAdapter)
    assert isinstance(get_query_execution_adapter("postgresql"), PostgresQueryExecutionAdapter)
    assert isinstance(get_query_execution_adapter("postgres"), PostgresQueryExecutionAdapter)

    with pytest.raises(DatabaseExecutionError) as exc_pg:
        execute_parameterized_query(
            "postgresql://localhost:5432/demo",
            "SELECT id FROM orders WHERE id = ?",
            [1],
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            database_type="postgresql",
        )
    assert exc_pg.value.code == "POSTGRES_ADAPTER_PENDING"

    with pytest.raises(DatabaseExecutionError) as exc_unknown:
        get_query_execution_adapter("oracle")
    assert exc_unknown.value.code == "UNSUPPORTED_DATABASE_TYPE"


# ---------------------------------------------------------------------------
# 6. Demo DB File Byte-for-Byte Unchanged After Read Tests
# ---------------------------------------------------------------------------


def test_demo_database_file_unchanged_after_read_queries(
    seeded_demo_template: Path,
) -> None:
    """Running read queries leaves both the seeded template DB and any real demo DB file byte-for-byte unchanged."""
    targets_to_verify: List[Path] = [seeded_demo_template]
    real_demo_candidate = BACKEND_DIR / "data" / "delivery_demo.db"
    if real_demo_candidate.is_file():
        targets_to_verify.append(real_demo_candidate)

    for db_file in targets_to_verify:
        before_hash = _sha256_file(db_file)
        before_size = db_file.stat().st_size

        res = execute_parameterized_query(
            f"sqlite:///{db_file}",
            "SELECT id, order_status FROM orders WHERE id = ?",
            [1],
            allowed_operations={"SELECT"},
            allowed_tables={"orders"},
            read_only=True,
            max_rows=10,
        )
        assert len(res.rows) == 1

        after_hash = _sha256_file(db_file)
        after_size = db_file.stat().st_size
        assert after_hash == before_hash
        assert after_size == before_size
