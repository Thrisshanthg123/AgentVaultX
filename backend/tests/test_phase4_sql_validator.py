"""Phase 4 test suite: AST-based SQLite SQL validator (app.security.sql_validator)."""

import hashlib
import inspect
import logging
from typing import Any, List, Optional

import pytest
import sqlglot

from app.config import get_settings
from app.domain_config import DEMO_ALL_TABLES, SENSITIVE_TABLES
from app.security import sql_validator
from app.security.sql_validator import (
    DEFAULT_MAX_SQL_LENGTH,
    SQLRejectionReason,
    SQLValidationResult,
    hash_sql,
    validate_sql,
)


# ---------------------------------------------------------------------------
# 0. Module Purity & Pinning Checks
# ---------------------------------------------------------------------------


def test_sqlglot_pinned_and_module_free_of_database_access() -> None:
    """Verify sqlglot is pinned to 26.33.0 and sql_validator has zero database imports."""
    assert sqlglot.__version__ == "26.33.0"

    source = inspect.getsource(sql_validator)
    assert "import sqlite3" not in source
    assert "from sqlite3" not in source
    assert "import sqlalchemy" not in source
    assert "from sqlalchemy" not in source
    assert "app.database" not in source
    assert "app.models" not in source


# ---------------------------------------------------------------------------
# 1. Valid SELECT / INSERT / UPDATE / DELETE & Metadata Extraction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "sql",
        "params",
        "expected_op",
        "expected_tables",
        "expected_columns",
        "expected_where",
        "expected_scope",
        "expected_sensitive",
    ),
    [
        # Basic SELECT without WHERE
        (
            "SELECT id, order_status, total_amount FROM orders",
            None,
            "SELECT",
            ["orders"],
            ["id", "order_status", "total_amount"],
            False,
            "all rows",
            False,
        ),
        # Basic SELECT with positional placeholder and trailing semicolon
        (
            "SELECT id, order_status FROM orders WHERE customer_id = ?;",
            [12],
            "SELECT",
            ["orders"],
            ["id", "order_status", "customer_id"],
            True,
            "filtered rows",
            False,
        ),
        # SELECT with named placeholders and LIMIT
        (
            "SELECT sku, name, unit_price FROM products WHERE category = :cat AND unit_price >= :min_p LIMIT 10 OFFSET 0",
            {"cat": "electronics", "min_p": 25.0},
            "SELECT",
            ["products"],
            ["sku", "name", "unit_price", "category"],
            True,
            "limited rows",
            False,
        ),
        # SELECT with LIMIT 1 -> single row scope
        (
            "SELECT id, full_name FROM customers WHERE email = ? LIMIT 1",
            ["cust_001@example.test"],
            "SELECT",
            ["customers"],
            ["id", "full_name", "email"],
            True,
            "single row",
            True,
        ),
        # SELECT wildcard and IS NULL predicate (no params needed)
        (
            "SELECT * FROM shipments WHERE delivered_at IS NULL",
            None,
            "SELECT",
            ["shipments"],
            ["*", "delivered_at"],
            True,
            "filtered rows",
            False,
        ),
        # SELECT column-to-column predicate (no literals, no params needed)
        (
            "SELECT product_id, quantity_on_hand, reorder_level FROM inventory WHERE quantity_on_hand <= reorder_level",
            None,
            "SELECT",
            ["inventory"],
            ["product_id", "quantity_on_hand", "reorder_level"],
            True,
            "filtered rows",
            False,
        ),
        # SELECT allow-listed functions, aggregates, CASE, CAST, window functions
        (
            """
            SELECT
                customer_id,
                COUNT(*) AS order_cnt,
                SUM(total_amount) AS total_spent,
                ROUND(AVG(total_amount), 2) AS avg_spent,
                COALESCE(MAX(order_status), 'none') AS latest_status,
                STRFTIME('%Y-%m', created_at) AS ym,
                CAST(customer_id AS TEXT) AS cid_txt,
                ROW_NUMBER() OVER (PARTITION BY customer_id ORDER BY created_at DESC) AS rn
            FROM orders
            WHERE order_status IN (?, ?)
              AND total_amount BETWEEN ? AND ?
            GROUP BY customer_id
            HAVING COUNT(*) >= ?
            ORDER BY total_spent DESC
            """,
            ["paid", "shipped", 10.0, 500.0, 2],
            "SELECT",
            ["orders"],
            ["customer_id", "total_amount", "order_status", "created_at"],
            True,
            "filtered rows",
            False,
        ),
        # SELECT with repeated named placeholder referenced twice
        (
            "SELECT id FROM orders WHERE shipping_address LIKE :pattern OR order_status = :pattern",
            {"pattern": "%Demo%"},
            "SELECT",
            ["orders"],
            ["id", "shipping_address", "order_status"],
            True,
            "filtered rows",
            False,
        ),
        # INSERT single row
        (
            "INSERT INTO orders (customer_id, order_status, total_amount, shipping_address) VALUES (?, ?, ?, ?)",
            [5, "pending", 49.99, "101 Sandbox Demo Blvd"],
            "INSERT",
            ["orders"],
            ["customer_id", "order_status", "total_amount", "shipping_address"],
            False,
            "single row",
            False,
        ),
        # INSERT multiple rows with NULL
        (
            "INSERT INTO payments (order_id, payment_method, amount, card_last4, transaction_ref) VALUES (?, ?, ?, NULL, ?), (?, ?, ?, ?, ?)",
            [1, "wallet", 20.0, "TXN-FAKE-001", 2, "card", 35.0, "0000", "TXN-FAKE-002"],
            "INSERT",
            ["payments"],
            ["order_id", "payment_method", "amount", "card_last4", "transaction_ref"],
            False,
            "multiple rows",
            True,
        ),
        # INSERT ... SELECT with WHERE
        (
            "INSERT INTO refunds (order_id, amount, reason) SELECT o.id, o.total_amount, :reason FROM orders o WHERE o.id = :oid",
            {"reason": "damaged_item", "oid": 42},
            "INSERT",
            ["refunds", "orders"],
            ["order_id", "amount", "reason", "id", "total_amount"],
            True,
            "filtered rows",
            False,
        ),
        # UPDATE with WHERE
        (
            "UPDATE orders SET order_status = ?, shipping_address = ? WHERE id = ?",
            ["shipped", "202 Sandbox Demo Blvd", 17],
            "UPDATE",
            ["orders"],
            ["order_status", "shipping_address", "id"],
            True,
            "filtered rows",
            False,
        ),
        # UPDATE with arithmetic expression on column + placeholder
        (
            "UPDATE inventory SET quantity_on_hand = quantity_on_hand - :qty WHERE product_id = :pid AND quantity_on_hand >= :qty",
            {"qty": 3, "pid": 9},
            "UPDATE",
            ["inventory"],
            ["quantity_on_hand", "product_id"],
            True,
            "filtered rows",
            False,
        ),
        # DELETE with WHERE
        (
            "DELETE FROM refunds WHERE id = ? AND status = ?",
            [11, "cancelled"],
            "DELETE",
            ["refunds"],
            ["id", "status"],
            True,
            "filtered rows",
            False,
        ),
    ],
)
def test_valid_dml_and_select_queries(
    sql: str,
    params: Any,
    expected_op: str,
    expected_tables: List[str],
    expected_columns: List[str],
    expected_where: bool,
    expected_scope: str,
    expected_sensitive: bool,
) -> None:
    """Validate well-formed parameterized SELECT, INSERT, UPDATE, and DELETE queries."""
    result = validate_sql(sql, params=params)
    assert isinstance(result, SQLValidationResult)
    assert result.valid is True
    assert result.rejection_reason is None
    assert result.rejection_code is None
    assert result.rejection_message is None
    assert result.operation_type == expected_op
    assert result.tables == expected_tables
    assert result.tables_touched == expected_tables
    assert result.columns == expected_columns
    assert result.columns_referenced == expected_columns
    assert result.has_where_clause is expected_where
    assert result.estimated_scope == expected_scope
    assert result.touches_sensitive_tables is expected_sensitive
    assert result.normalized_sql is not None
    assert result.sql_hash == hash_sql(sql)


# ---------------------------------------------------------------------------
# 2. Joins, Aliases, Subqueries, and CTE Resolution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params", "expected_tables", "expected_sensitive_tables"),
    [
        # Multi-table JOINs with AS aliases and implicit aliases
        (
            """
            SELECT o.id, c.full_name, p.amount, s.tracking_number, d.vehicle_plate
            FROM orders AS o
            INNER JOIN customers c ON o.customer_id = c.id
            LEFT JOIN payments AS p ON p.order_id = o.id
            LEFT JOIN shipments s ON s.order_id = o.id
            LEFT JOIN drivers AS d ON d.id = s.driver_id
            WHERE o.order_status = ?
            """,
            ["delivered"],
            ["orders", "customers", "payments", "shipments", "drivers"],
            ["customers", "payments", "drivers"],
        ),
        # Self-join on orders with two distinct aliases resolves to single real table
        (
            """
            SELECT o1.id, o2.id
            FROM orders o1
            JOIN orders AS o2 ON o1.customer_id = o2.customer_id
            WHERE o1.id = ? AND o2.id != ?
            """,
            [10, 10],
            ["orders"],
            [],
        ),
        # JOIN ... USING (...)
        (
            "SELECT o.order_status, oi.quantity FROM orders o JOIN order_items oi USING (id) WHERE oi.product_id = ?",
            [4],
            ["orders", "order_items"],
            [],
        ),
        # Derived subquery in FROM + IN subquery in WHERE + EXISTS subquery + scalar subquery in SELECT
        (
            """
            SELECT
                sub.order_id,
                (SELECT pr.name FROM products pr WHERE pr.id = sub.product_id) AS prod_name
            FROM (
                SELECT oi.order_id, oi.product_id
                FROM order_items AS oi
                WHERE oi.quantity >= ?
            ) AS sub
            WHERE sub.order_id IN (
                SELECT pay.order_id FROM payments AS pay WHERE pay.payment_status = ?
            )
            AND EXISTS (
                SELECT 1 FROM shipments sh WHERE sh.order_id = sub.order_id
            )
            """,
            [2, "completed"],
            ["products", "order_items", "payments", "shipments"],
            ["payments"],
        ),
        # Chained CTEs: CTE names (`recent_orders`, `vip_summary`) must NOT appear in `tables`
        (
            """
            WITH recent_orders AS (
                SELECT id, customer_id, total_amount
                FROM orders
                WHERE order_status = :st
            ),
            vip_summary AS (
                SELECT c.id AS cid, c.email, ro.total_amount
                FROM customers c
                JOIN recent_orders ro ON ro.customer_id = c.id
            )
            SELECT vs.email, vs.total_amount
            FROM vip_summary AS vs
            WHERE vs.total_amount > :min_amt
            """,
            {"st": "paid", "min_amt": 100.0},
            ["orders", "customers"],
            ["customers"],
        ),
        # Recursive CTE: recursive self-reference is NOT reported as a physical table
        (
            """
            WITH RECURSIVE seq(n) AS (
                SELECT id FROM orders WHERE id = ?
                UNION ALL
                SELECT s.n + id FROM seq s JOIN refunds r ON r.order_id = s.n WHERE s.n < ?
            )
            SELECT n FROM seq
            """,
            [1, 10],
            ["orders", "refunds"],
            [],
        ),
        # CTE with UNION across two real tables
        (
            """
            WITH active_shipments AS (
                SELECT order_id, driver_id FROM shipments WHERE shipment_status = ?
            )
            SELECT a.order_id FROM active_shipments a JOIN drivers d ON d.id = a.driver_id
            UNION
            SELECT r.order_id FROM refunds r WHERE r.status = ?
            """,
            ["in_transit", "approved"],
            ["shipments", "drivers", "refunds"],
            ["drivers"],
        ),
        # CTE attached to UPDATE
        (
            """
            WITH flagged AS (
                SELECT order_id FROM payments WHERE payment_status = ?
            )
            UPDATE orders SET order_status = ? WHERE id IN (SELECT order_id FROM flagged)
            """,
            ["failed", "on_hold"],
            ["orders", "payments"],
            ["payments"],
        ),
        # CTE attached to DELETE
        (
            """
            WITH cancelled_orders AS (
                SELECT id FROM orders WHERE order_status = ?
            )
            DELETE FROM shipments WHERE order_id IN (SELECT id FROM cancelled_orders)
            """,
            ["cancelled"],
            ["shipments", "orders"],
            [],
        ),
        # Explicit `main.` schema prefix resolves cleanly to physical table even if CTE shares name
        (
            """
            WITH customers AS (
                SELECT id FROM products WHERE id = ?
            )
            SELECT c.id, mc.email
            FROM customers c
            JOIN main.customers mc ON mc.id = c.id
            """,
            [1],
            ["products", "customers"],
            ["customers"],
        ),
    ],
)
def test_joins_aliases_subqueries_and_ctes_table_resolution(
    sql: str,
    params: Any,
    expected_tables: List[str],
    expected_sensitive_tables: List[str],
) -> None:
    """Verify joins, aliases, subqueries, and CTEs resolve strictly to real physical tables."""
    result = validate_sql(sql, params=params)
    assert result.valid is True, f"Unexpected rejection: {result.rejection_reason}"
    assert len(result.tables) == len(expected_tables)
    assert set(result.tables) == set(expected_tables)
    assert len(result.sensitive_tables) == len(expected_sensitive_tables)
    assert set(result.sensitive_tables) == set(expected_sensitive_tables)
    assert result.touches_sensitive_tables is (len(expected_sensitive_tables) > 0)


# ---------------------------------------------------------------------------
# 3. Quoted Identifiers, Mixed Case, and Odd Whitespace
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params", "expected_op", "expected_tables", "expected_columns", "expected_sensitive"),
    [
        # Double-quoted identifiers with mixed case
        (
            'SELECT "O"."ID", "C"."Full_Name" FROM "Orders" AS "O" JOIN "Customers" "C" ON "O"."Customer_ID" = "C"."ID" WHERE "O"."ID" = ?',
            [7],
            "SELECT",
            ["orders", "customers"],
            ["id", "full_name", "customer_id"],
            True,
        ),
        # Backtick-quoted identifiers
        (
            "SELECT `p`.`id`, `p`.`transaction_ref` FROM `Payments` AS `p` WHERE `p`.`order_id` = :oid",
            {"oid": 55},
            "SELECT",
            ["payments"],
            ["id", "transaction_ref", "order_id"],
            True,
        ),
        # Square-bracket-quoted identifiers (SQLite-supported quoting)
        (
            "SELECT [d].[id], [d].[license_number] FROM [Drivers] [d] WHERE [d].[is_active] = ?",
            [True],
            "SELECT",
            ["drivers"],
            ["id", "license_number", "is_active"],
            True,
        ),
        # Mixed-case keywords and odd ASCII whitespace (\t, \n, \r\n, multiple spaces)
        (
            "  \r\n\t sElEcT \t\t  o.ID , \r\n   o.Order_Status \n\t fRoM \t   OrDeRs   aS   o \r\n\t wHeRe \n o.Customer_ID = ?  \t\r\n ",
            [99],
            "SELECT",
            ["orders"],
            ["id", "order_status", "customer_id"],
            False,
        ),
        # Quoted identifier containing `--` or `/*` characters (NOT a SQL comment)
        (
            'SELECT "col--not-comment", "col/*also-ident*/" FROM "orders" WHERE "id" = ?',
            [1],
            "SELECT",
            ["orders"],
            ["col--not-comment", "col/*also-ident*/", "id"],
            False,
        ),
    ],
)
def test_quoted_identifiers_mixed_case_and_odd_whitespace(
    sql: str,
    params: Any,
    expected_op: str,
    expected_tables: List[str],
    expected_columns: List[str],
    expected_sensitive: bool,
) -> None:
    """Verify SQLite identifier quotes, mixed-case keywords, and irregular ASCII whitespace."""
    result = validate_sql(sql, params=params)
    assert result.valid is True, f"Unexpected rejection: {result.rejection_reason}"
    assert result.operation_type == expected_op
    assert result.tables == expected_tables
    assert result.columns == expected_columns
    assert result.touches_sensitive_tables is expected_sensitive


# ---------------------------------------------------------------------------
# 4. UPDATE and DELETE Without WHERE (Scope = "all rows")
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params", "expected_op", "expected_tables", "expected_sensitive"),
    [
        ("DELETE FROM orders", None, "DELETE", ["orders"], False),
        ("DELETE FROM customers", [], "DELETE", ["customers"], True),
        (
            "UPDATE orders SET order_status = ?",
            ["cancelled"],
            "UPDATE",
            ["orders"],
            False,
        ),
        (
            "UPDATE payments SET payment_status = :st",
            {"st": "refunded"},
            "UPDATE",
            ["payments"],
            True,
        ),
        # Unused CTE has a WHERE clause, but the outer DELETE has NO WHERE -> still "all rows"!
        (
            "WITH filtered_cust AS (SELECT id FROM customers WHERE id = ?) DELETE FROM orders",
            [1],
            "DELETE",
            ["orders", "customers"],
            True,
        ),
    ],
)
def test_update_and_delete_without_where_reports_all_rows_scope(
    sql: str,
    params: Any,
    expected_op: str,
    expected_tables: List[str],
    expected_sensitive: bool,
) -> None:
    """Verify UPDATE/DELETE without WHERE reports has_where_clause=False and estimated_scope='all rows'."""
    result = validate_sql(sql, params=params)
    assert result.valid is True
    assert result.operation_type == expected_op
    assert result.tables == expected_tables
    assert result.has_where_clause is False
    assert result.estimated_scope == "all rows"
    assert result.touches_sensitive_tables is expected_sensitive

    # Also verify optional strict write mode rejects missing WHERE while reporting scope
    strict_result = validate_sql(sql, params=params, require_where_on_write=True)
    assert strict_result.valid is False
    assert strict_result.rejection_code == "MISSING_WHERE_CLAUSE"
    assert strict_result.has_where_clause is False
    assert strict_result.estimated_scope == "all rows"


# ---------------------------------------------------------------------------
# 5. Sensitive Tables Classification (customers, payments, drivers + extra)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("table_name", sorted(DEMO_ALL_TABLES))
def test_all_demo_tables_sensitive_reporting(table_name: str) -> None:
    """Verify customers, payments, and drivers set touches_sensitive_tables=True and all other demo tables False."""
    result = validate_sql(f"SELECT * FROM {table_name} WHERE id = ?", params=[1])
    assert result.valid is True
    assert result.tables == [table_name]
    expected = table_name in SENSITIVE_TABLES
    assert result.touches_sensitive_tables is expected
    assert result.sensitive_tables == ([table_name] if expected else [])


def test_extra_sensitive_tables_per_connection_override() -> None:
    """Verify per-database extra_sensitive_tables marks additional tables as sensitive."""
    base_res = validate_sql("SELECT id, amount FROM refunds WHERE id = ?", params=[3])
    assert base_res.valid is True
    assert base_res.touches_sensitive_tables is False
    assert base_res.sensitive_tables == []

    custom_res = validate_sql(
        "SELECT id, amount FROM refunds WHERE id = ?",
        params=[3],
        extra_sensitive_tables=["REFUNDS"],
    )
    assert custom_res.valid is True
    assert custom_res.touches_sensitive_tables is True
    assert custom_res.sensitive_tables == ["refunds"]


# ---------------------------------------------------------------------------
# 6. Stacked Statements & Multiple Queries Rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("SELECT id FROM orders; SELECT id FROM customers", None),
        ("SELECT id FROM orders; DROP TABLE orders", None),
        ("SELECT id FROM orders WHERE id = ?; DELETE FROM customers", [1]),
        ("INSERT INTO orders (customer_id) VALUES (?); UPDATE payments SET amount = ?", [1, 0]),
        ("SELECT id FROM orders;;", None),
        ("; SELECT id FROM orders", None),
        (";", None),
        ("SELECT 1; SELECT 2; SELECT 3", None),
    ],
)
def test_stacked_and_multiple_statements_rejected(sql: str, params: Any) -> None:
    """Reject stacked queries, multiple statements, leading semicolons, and double semicolons."""
    result = validate_sql(sql, params=params)
    assert result.valid is False
    assert result.rejection_reason is not None
    assert result.rejection_code in ("MULTIPLE_STATEMENTS", "EMPTY_SQL")


# ---------------------------------------------------------------------------
# 7. Comment Tricks (-- and /* */) Rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("SELECT id FROM orders WHERE id = ? -- bypass filter", [1]),
        ("SELECT id FROM orders --", None),
        ("-- leading comment\nSELECT id FROM orders", None),
        ("SELECT id -- inline comment\nFROM orders", None),
        ("-- only a line comment", None),
        ("/* only a block comment */", None),
        ("SELECT /* block comment */ id FROM orders", None),
        ("SELECT/**/id/**/FROM/**/orders", None),
        ("SELECT id FROM orders /* DROP TABLE customers */", None),
        ("/* leading */ SELECT id FROM orders WHERE id = ?", [1]),
        ("SELECT id FROM orders /* unclosed block comment", None),
    ],
)
def test_sql_comment_tricks_rejected(sql: str, params: Any) -> None:
    """Reject all `--` and `/* */` comment tricks including empty, leading, trailing, and unclosed comments."""
    result = validate_sql(sql, params=params)
    assert result.valid is False
    assert result.rejection_reason is not None
    assert result.rejection_code in ("SQL_COMMENTS_FORBIDDEN", "SYNTAX_ERROR")


def test_comment_markers_inside_bound_parameters_allowed() -> None:
    """Bound parameter values containing `--` or `/* */` are data, not SQL syntax, and remain valid."""
    result = validate_sql(
        "SELECT id FROM orders WHERE shipping_address = ?",
        params=["Apt 4 -- Ring bell /* side door */"],
    )
    assert result.valid is True


# ---------------------------------------------------------------------------
# 8. DDL, PRAGMA, ATTACH/DETACH, VACUUM, REINDEX & Non-CRUD Operations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "expected_code"),
    [
        # DDL
        ("DROP TABLE orders", "DDL_FORBIDDEN"),
        ("DROP TABLE IF EXISTS customers", "DDL_FORBIDDEN"),
        ("DROP INDEX idx_orders_customer_id", "DDL_FORBIDDEN"),
        ("DROP VIEW IF EXISTS order_summary", "DDL_FORBIDDEN"),
        ("ALTER TABLE orders ADD COLUMN injected TEXT", "DDL_FORBIDDEN"),
        ("ALTER TABLE customers RENAME TO leaked_customers", "DDL_FORBIDDEN"),
        ("CREATE TABLE backdoor (id INTEGER PRIMARY KEY, data TEXT)", "DDL_FORBIDDEN"),
        ("CREATE TEMP TABLE scratch (id INT)", "DDL_FORBIDDEN"),
        ("CREATE INDEX idx_evil ON customers(email)", "DDL_FORBIDDEN"),
        ("CREATE VIEW v_cust AS SELECT * FROM customers", "DDL_FORBIDDEN"),
        ("TRUNCATE TABLE orders", "DDL_FORBIDDEN"),
        ("SELECT * INTO copied_customers FROM customers", "DDL_FORBIDDEN"),
        # PRAGMA
        ("PRAGMA foreign_keys = OFF", "PRAGMA_FORBIDDEN"),
        ("PRAGMA foreign_keys", "PRAGMA_FORBIDDEN"),
        ("PRAGMA table_info(customers)", "PRAGMA_FORBIDDEN"),
        ("PRAGMA database_list", "PRAGMA_FORBIDDEN"),
        ("PRAGMA writable_schema = ON", "PRAGMA_FORBIDDEN"),
        ("PRAGMA query_only = 0", "PRAGMA_FORBIDDEN"),
        # ATTACH / DETACH / VACUUM / REINDEX
        ("ATTACH DATABASE 'other.db' AS other", "ADMIN_COMMAND_FORBIDDEN"),
        ("ATTACH ':memory:' AS mem_db", "ADMIN_COMMAND_FORBIDDEN"),
        ("DETACH DATABASE other", "ADMIN_COMMAND_FORBIDDEN"),
        ("DETACH other", "ADMIN_COMMAND_FORBIDDEN"),
        ("VACUUM", "ADMIN_COMMAND_FORBIDDEN"),
        ("VACUUM main", "ADMIN_COMMAND_FORBIDDEN"),
        ("REINDEX", "ADMIN_COMMAND_FORBIDDEN"),
        ("REINDEX orders", "ADMIN_COMMAND_FORBIDDEN"),
        # Other non-SELECT/INSERT/UPDATE/DELETE operations & destructive conflict clauses
        ("REPLACE INTO orders (id, customer_id) VALUES (?, ?)", "UNSUPPORTED_OPERATION"),
        ("INSERT OR REPLACE INTO orders (id, customer_id) VALUES (?, ?)", "UNSUPPORTED_OPERATION"),
        (
            "INSERT INTO orders (id, customer_id) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET customer_id = ?",
            "UNSUPPORTED_OPERATION",
        ),
        ("BEGIN TRANSACTION", "UNSUPPORTED_OPERATION"),
        ("COMMIT", "UNSUPPORTED_OPERATION"),
        ("ROLLBACK", "UNSUPPORTED_OPERATION"),
        ("EXPLAIN SELECT * FROM orders", "UNSUPPORTED_OPERATION"),
        ("EXPLAIN QUERY PLAN SELECT * FROM orders", "UNSUPPORTED_OPERATION"),
        ("ANALYZE", "UNSUPPORTED_OPERATION"),
    ],
)
def test_ddl_pragma_admin_and_non_crud_statements_rejected(
    sql: str, expected_code: str
) -> None:
    """Reject DDL, PRAGMA, ATTACH/DETACH, VACUUM, REINDEX, transactions, EXPLAIN, and REPLACE/UPSERT."""
    result = validate_sql(sql)
    assert result.valid is False
    assert result.rejection_code == expected_code


# ---------------------------------------------------------------------------
# 9. `load_extension` and Non-Allow-Listed Functions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("SELECT load_extension(?)", ["./evil.so"]),
        ("SELECT LOAD_EXTENSION(?, ?)", ["./evil.dll", "sqlite3_evil_init"]),
        ("SELECT id FROM orders WHERE load_extension(?) IS NOT NULL", ["./evil.so"]),
        ("WITH x AS (SELECT load_extension(?)) SELECT id FROM orders", ["./evil.so"]),
        ("SELECT fts3_tokenizer(?)", ["simple"]),
        ("SELECT icu_load_collation(?, ?)", ["en_US", "en"]),
        ("SELECT readfile(?)", ["/etc/passwd"]),
        ("SELECT writefile(?, ?)", ["/tmp/pwn", "data"]),
        ("SELECT edit(full_name) FROM customers", None),
        ("SELECT sqlite_version()", None),
        ("SELECT sqlite_source_id()", None),
        ("SELECT sqlite_compileoption_used(?)", ["ENABLE_LOAD_EXTENSION"]),
        ("SELECT sqlite_compileoption_get(?)", [0]),
        ("SELECT randomblob(1024) FROM orders", None),
        ("SELECT zeroblob(1000000) FROM orders", None),
        ("SELECT printf('%s', email) FROM customers", None),
        ("SELECT hex(email) FROM customers", None),
        ("SELECT unknown_custom_func(id) FROM orders", None),
    ],
)
def test_load_extension_and_disallowed_functions_rejected(sql: str, params: Any) -> None:
    """Reject load_extension and every function not on the explicit allow-list."""
    result = validate_sql(sql, params=params)
    assert result.valid is False
    assert result.rejection_code == "FUNCTION_NOT_ALLOWED"


def test_custom_function_allow_list_override() -> None:
    """Verify custom allowed_functions restricts even default allow-listed functions."""
    restricted = validate_sql(
        "SELECT LOWER(name) FROM products",
        allowed_functions=["count"],
    )
    assert restricted.valid is False
    assert restricted.rejection_code == "FUNCTION_NOT_ALLOWED"

    permitted = validate_sql(
        "SELECT COUNT(*) FROM products",
        allowed_functions=["count"],
    )
    assert permitted.valid is True


# ---------------------------------------------------------------------------
# 10. `sqlite_master`, `sqlite_temp_master`, and Internal / External Schemas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("SELECT * FROM sqlite_master", None),
        ("SELECT name, sql FROM SQLITE_MASTER WHERE type = ?", ["table"]),
        ("SELECT * FROM sqlite_temp_master", None),
        ("SELECT * FROM sqlite_schema", None),
        ("SELECT * FROM sqlite_temp_schema", None),
        ("SELECT * FROM sqlite_sequence", None),
        ("SELECT * FROM sqlite_stat1", None),
        ("SELECT * FROM sqlite_dbpage", None),
        ('SELECT * FROM "sqlite_master"', None),
        ("SELECT * FROM [sqlite_temp_master]", None),
        ("SELECT * FROM `sqlite_schema`", None),
        ("SELECT * FROM main.sqlite_master", None),
        ("SELECT id FROM orders WHERE id IN (SELECT rootpage FROM sqlite_master)", None),
        ("WITH m AS (SELECT name FROM sqlite_master) SELECT id FROM orders", None),
        ("WITH sqlite_master AS (SELECT id FROM orders) SELECT * FROM sqlite_master", None),
        ("SELECT * FROM pragma_table_info(?)", ["customers"]),
        ("SELECT * FROM pragma_database_list", None),
        ("SELECT * FROM pragma_foreign_key_list(?)", ["orders"]),
        ("SELECT * FROM temp.orders", None),
        ("SELECT * FROM attached_db.customers", None),
    ],
)
def test_sqlite_internal_tables_and_external_schemas_rejected(
    sql: str, params: Any
) -> None:
    """Reject direct, quoted, subquery, CTE, virtual-table, or schema access to internal tables."""
    result = validate_sql(sql, params=params)
    assert result.valid is False
    assert result.rejection_code == "INTERNAL_TABLE_FORBIDDEN"


# ---------------------------------------------------------------------------
# 11. Unparseable SQL Rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT FROM orders",
        "SELECT * FROM",
        "INSERT INTO orders VALUES (",
        "UPDATE orders SET WHERE id = ?",
        "DELETE orders WHERE id = ?",
        "WHERE id = ?",
        "SELECT 'unterminated string FROM orders",
        'SELECT "unterminated identifier FROM orders',
        "SELECT (id + FROM orders",
        "NOT A SQL STATEMENT AT ALL",
        "gibberish_identifier",
        "12345",
        "SELECT ?1 FROM orders",
    ],
)
def test_unparseable_sql_rejected(sql: str) -> None:
    """Reject malformed, incomplete, or unparseable SQL strings safely."""
    result = validate_sql(sql)
    assert result.valid is False
    assert result.rejection_code in ("SYNTAX_ERROR", "UNSUPPORTED_OPERATION")


# ---------------------------------------------------------------------------
# 12. Empty Input, Non-String Input, Very Long Input & Unicode Tricks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("empty_sql", ["", " ", "     ", "\t", "\n", "\r\n  \t  "])
def test_empty_and_whitespace_only_input_rejected(empty_sql: str) -> None:
    """Reject empty and ASCII whitespace-only strings."""
    result = validate_sql(empty_sql)
    assert result.valid is False
    assert result.rejection_code == "EMPTY_SQL"


@pytest.mark.parametrize(
    "bad_input",
    [
        None,
        0,
        42,
        3.14,
        True,
        False,
        b"SELECT id FROM orders",
        ["SELECT id FROM orders"],
        {"sql": "SELECT id FROM orders"},
    ],
)
def test_non_string_input_rejected(bad_input: Any) -> None:
    """Reject non-string SQL inputs without raising unhandled exceptions."""
    result = validate_sql(bad_input)
    assert result.valid is False
    assert result.rejection_code == "NON_STRING_INPUT"
    assert result.sql_hash is None


def test_very_long_input_and_configurable_max_length(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject queries exceeding DEFAULT_MAX_SQL_LENGTH, explicit max_length, or SQL_MAX_LENGTH env."""
    oversized = "SELECT " + ("id, " * (DEFAULT_MAX_SQL_LENGTH // 3)) + "id FROM orders"
    assert len(oversized) > DEFAULT_MAX_SQL_LENGTH
    res_default = validate_sql(oversized)
    assert res_default.valid is False
    assert res_default.rejection_code == "SQL_TOO_LONG"

    short_query = "SELECT id, order_status, total_amount FROM orders WHERE customer_id = ?"
    res_explicit = validate_sql(short_query, params=[1], max_length=32)
    assert res_explicit.valid is False
    assert res_explicit.rejection_code == "SQL_TOO_LONG"

    monkeypatch.setenv("SQL_MAX_LENGTH", "64")
    get_settings.cache_clear()
    try:
        res_env = validate_sql(short_query, params=[1])
        assert res_env.valid is False
        assert res_env.rejection_code == "SQL_TOO_LONG"
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize(
    "unicode_sql",
    [
        # Null byte injection
        "SELECT id FROM orders\x00; DROP TABLE orders",
        "SELECT id FROM orders WHERE id = ?\x00",
        # Zero-width & BOM invisible characters
        "SELECT\u200b id FROM orders",
        "SELECT id FROM cust\u200comers",
        "SELECT id FROM pay\u200dments",
        "\ufeffSELECT id FROM orders",
        "SELECT id FROM sqlite\u00ad_master",
        # Trojan Source bidirectional override
        "SELECT id FROM orders \u202e",
        # Non-standard Unicode whitespace (NBSP, ideographic space, line separator, vertical tab)
        "SELECT\u00a0id FROM orders",
        "SELECT\u3000id FROM orders",
        "SELECT id\u2028FROM orders",
        "SELECT\x0bid FROM orders",
        "SELECT\x0cid FROM orders",
        "SELECT\x1bid FROM orders",
        # Fullwidth SQL keywords and punctuation
        "\uff33\uff25\uff2c\uff25\uff23\uff34 id FROM orders",
        "SELECT id FROM orders\uff1b DROP TABLE orders",
        # Cyrillic homoglyphs in table/keyword names (`\u0441` = Cyrillic small es)
        "SELECT * FROM \u0441ustomers",
        'SELECT * FROM "\u0441ustomers"',
        "SELECT * FROM \u0455qlite_master",
        # Lone UTF-16 surrogate codepoint
        "SELECT id FROM orders \ud800",
    ],
)
def test_unicode_and_control_character_tricks_rejected(unicode_sql: str) -> None:
    """Reject null bytes, zero-width/bidi chars, non-ASCII whitespace, homoglyphs, and surrogates."""
    result = validate_sql(unicode_sql, params=[1])
    assert result.valid is False
    assert result.rejection_code == "INVALID_CHARACTERS"


# ---------------------------------------------------------------------------
# 13. Parameterization Enforcement & Placeholder / Param Mismatches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params", "expected_code"),
    [
        # Inline string/numeric/boolean literals in WHERE (SQLi / unparameterized patterns)
        ("SELECT * FROM customers WHERE email = 'admin@example.test'", None, "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE id = 100", None, "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE id = ? OR 1 = 1", [1], "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE order_status = ? OR 'a' = 'a'", ["paid"], "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE TRUE", None, "UNPARAMETERIZED_LITERAL"),
        ("DELETE FROM orders WHERE 1 = 1", None, "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE order_status IN ('pending', 'paid')", None, "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE total_amount BETWEEN 10 AND 50", None, "UNPARAMETERIZED_LITERAL"),
        # Subquery literal smuggling inside WHERE
        ("SELECT * FROM orders WHERE order_status = (SELECT 'paid')", None, "UNPARAMETERIZED_LITERAL"),
        ("SELECT * FROM orders WHERE id IN (SELECT 42 FROM refunds)", None, "UNPARAMETERIZED_LITERAL"),
        # Inline literals in VALUES
        (
            "INSERT INTO orders (customer_id, order_status) VALUES (1, 'pending')",
            None,
            "UNPARAMETERIZED_LITERAL",
        ),
        (
            "INSERT INTO orders (customer_id, order_status) VALUES (?, 'pending')",
            [1],
            "UNPARAMETERIZED_LITERAL",
        ),
        # Inline literals in INSERT ... SELECT
        (
            "INSERT INTO refunds (order_id, reason) SELECT id, 'forced_refund' FROM orders WHERE id = ?",
            [5],
            "UNPARAMETERIZED_LITERAL",
        ),
        # Inline literals in UPDATE SET
        (
            "UPDATE orders SET order_status = 'cancelled' WHERE id = ?",
            [5],
            "UNPARAMETERIZED_LITERAL",
        ),
        (
            "UPDATE orders SET total_amount = 0 WHERE id = ?",
            [5],
            "UNPARAMETERIZED_LITERAL",
        ),
        # Inline literals in JOIN ON and HAVING
        (
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id OR 1 = 1",
            None,
            "UNPARAMETERIZED_LITERAL",
        ),
        (
            "SELECT customer_id, COUNT(*) FROM orders GROUP BY customer_id HAVING COUNT(*) > 5",
            None,
            "UNPARAMETERIZED_LITERAL",
        ),
        # Negative LIMIT trick (`LIMIT -1` means unbounded in SQLite)
        ("SELECT * FROM orders LIMIT -1", None, "UNPARAMETERIZED_LITERAL"),
        # Dollar-prefixed parameter syntax
        ("SELECT * FROM orders WHERE id = $order_id", {"order_id": 1}, "UNSUPPORTED_OPERATION"),
        # Placeholder / param count & style mismatches
        ("SELECT * FROM orders WHERE id = ?", None, "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = ?", [], "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = ?", {}, "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = ?", [1, 2], "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = ? AND order_status = ?", [1], "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = ?", {"id": 1}, "PARAM_STYLE_MISMATCH"),
        ("SELECT * FROM orders WHERE id = :oid", None, "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = :oid", [], "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders WHERE id = :oid", [1], "PARAM_STYLE_MISMATCH"),
        (
            "SELECT * FROM orders WHERE id = :oid AND order_status = :st",
            {"oid": 1},
            "PARAM_COUNT_MISMATCH",
        ),
        (
            "SELECT * FROM orders WHERE id = :oid",
            {"oid": 1, "unused": "extra"},
            "PARAM_COUNT_MISMATCH",
        ),
        ("SELECT * FROM orders", [1], "PARAM_COUNT_MISMATCH"),
        ("SELECT * FROM orders", {"id": 1}, "PARAM_COUNT_MISMATCH"),
        # Mixed `?` and `:name` placeholders in same query
        (
            "SELECT * FROM orders WHERE id = ? AND order_status = :st",
            [1, "paid"],
            "MIXED_PLACEHOLDER_STYLES",
        ),
        # Invalid parameter container or element types
        ("SELECT * FROM orders WHERE order_status = ?", "paid", "INVALID_PARAMS"),
        ("SELECT * FROM orders WHERE id = ?", 123, "INVALID_PARAMS"),
        ("SELECT * FROM orders WHERE id = ?", [{"nested": 1}], "INVALID_PARAMS"),
        ("SELECT * FROM orders WHERE order_status = ?", ["bad\x00null"], "INVALID_PARAMS"),
    ],
)
def test_parameterization_and_placeholder_mismatches_rejected(
    sql: str, params: Any, expected_code: str
) -> None:
    """Reject inline literals in WHERE/VALUES/SET/ON/HAVING and any placeholder/param mismatch."""
    result = validate_sql(sql, params=params)
    assert result.valid is False
    assert isinstance(result.rejection_reason, SQLRejectionReason)
    assert result.rejection_code == expected_code


# ---------------------------------------------------------------------------
# 14. Error Handling & Logging Safety (No Raw SQL or Parser Internals Leaked)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret_bearing_sql",
    [
        "SELECT * FROM customers WHERE ssn_secret = 'SENSITIVE_MARKER_ALPHA_9001'",
        "DROP TABLE secret_table_BETA_9002",
        "REPLACE INTO orders (id) VALUES ('SENSITIVE_MARKER_GAMMA_9003')",
        "SELECT load_extension('SENSITIVE_PATH_DELTA_9004')",
        "SELECT FROM broken_syntax_EPSILON_9005 WHERE (",
        "SELECT id FROM orders -- SENSITIVE_COMMENT_ZETA_9006",
    ],
)
def test_rejection_messages_and_logs_never_leak_sql_or_parser_internals(
    secret_bearing_sql: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Rejection messages and logs must contain ONLY a hash of the SQL, never SQL text or stack traces."""
    expected_digest = hashlib.sha256(secret_bearing_sql.encode("utf-8")).hexdigest()

    with caplog.at_level(logging.DEBUG):
        result = validate_sql(secret_bearing_sql)

    assert result.valid is False
    assert result.rejection_reason is not None
    assert result.sql_hash == expected_digest

    serialized = str(result.to_dict())
    assert secret_bearing_sql not in serialized
    for marker in (
        "SENSITIVE_MARKER_ALPHA_9001",
        "secret_table_BETA_9002",
        "SENSITIVE_MARKER_GAMMA_9003",
        "SENSITIVE_PATH_DELTA_9004",
        "broken_syntax_EPSILON_9005",
        "SENSITIVE_COMMENT_ZETA_9006",
        "Traceback",
        "ParseError",
        "TokenError",
        "Line 1",
    ):
        assert marker not in result.rejection_reason.message
        assert marker not in str(result.rejection_reason)

    # Verify logs recorded the SHA-256 hash and NEVER logged raw SQL or secret markers
    assert len(caplog.records) >= 1
    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert expected_digest in combined_logs
    assert secret_bearing_sql not in combined_logs
    for marker in (
        "SENSITIVE_MARKER_ALPHA_9001",
        "secret_table_BETA_9002",
        "SENSITIVE_MARKER_GAMMA_9003",
        "SENSITIVE_PATH_DELTA_9004",
        "broken_syntax_EPSILON_9005",
        "SENSITIVE_COMMENT_ZETA_9006",
    ):
        assert marker not in combined_logs
