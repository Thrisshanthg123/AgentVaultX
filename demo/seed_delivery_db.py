"""Idempotent seed script for the protected Amazon-style delivery demo database.

Usage (from repository root):
    DEMO_DATABASE_URL=sqlite:///./data/delivery_demo.db python demo/seed_delivery_db.py

Guarantees:
- Reads DEMO_DATABASE_URL strictly from environment variables or .env (never hardcoded).
- Refuses to touch the metadata database (DATABASE_URL / agentvaultx_meta.db).
- Idempotent: cleanly recreates the demo SQLite file on each run and populates
  deterministic synthetic data (~50 customers, ~30 products, 30 inventory records,
  ~20 drivers, ~200 orders, order_items, shipments, payments, refunds).
- Uses ONLY unmistakably synthetic test identifiers (@example.test, +1-555-01xx,
  FAKE-DL-*, TEST-VAN-*, Synthetic Customer/Driver names) — zero real-looking PII.
"""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import random
import sys
from typing import Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_PATH = REPO_ROOT / "backend"
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from dotenv import load_dotenv  # noqa: E402
from sqlalchemy import func, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.database import build_engine  # noqa: E402
from app.domain_config import DEMO_ALL_TABLES, SENSITIVE_TABLES  # noqa: E402
from app.models.demo_models import (  # noqa: E402
    Customer,
    DemoBase,
    Driver,
    Inventory,
    Order,
    OrderItem,
    Payment,
    Product,
    Refund,
    Shipment,
)
from app.utils.db_adapter import get_database_adapter  # noqa: E402

TARGET_CUSTOMER_COUNT = 50
TARGET_PRODUCT_COUNT = 30
TARGET_DRIVER_COUNT = 20
TARGET_ORDER_COUNT = 200

SYNTHETIC_CITIES = (
    "Fakeville",
    "Testburg",
    "Mockton",
    "Sandboxia",
    "SimCityDemo",
)

PRODUCT_CATALOG_TEMPLATES = (
    ("electronics", "Wireless Studio Headphones", 189.00),
    ("electronics", "Compact Mechanical Keyboard", 119.50),
    ("electronics", "USB-C Docking Station", 149.00),
    ("electronics", "27-Inch 4K Monitor", 429.00),
    ("electronics", "Portable NVMe SSD 1TB", 99.00),
    ("home", "Insulated Electric Kettle", 58.00),
    ("home", "HEPA Desk Air Purifier", 134.00),
    ("home", "LED Task Desk Lamp", 44.50),
    ("home", "Vacuum Storage Bag Set", 26.00),
    ("home", "Ceramic Coffee Dripper", 31.00),
    ("books", "Systems Architecture Guide", 49.00),
    ("books", "Distributed SQL Internals", 54.00),
    ("books", "Practical Security Engineering", 62.00),
    ("books", "Clean API Design Patterns", 41.00),
    ("books", "Testing Microservices Handbook", 46.00),
    ("fitness", "Cast-Iron Kettlebell 16kg", 74.00),
    ("fitness", "High-Density Foam Roller", 29.00),
    ("fitness", "Adjustable Jump Rope", 18.50),
    ("fitness", "Resistance Band Kit", 34.00),
    ("fitness", "Cork Yoga Block Pair", 24.00),
    ("office", "Ergonomic Footrest Cushion", 39.00),
    ("office", "Aluminum Laptop Stand", 52.00),
    ("office", "Grid Hardcover Notebook Pack", 22.00),
    ("office", "Cable Management Tray", 27.50),
    ("office", "Acoustic Desk Mat", 33.00),
    ("kitchen", "Stainless Digital Kitchen Scale", 25.00),
    ("kitchen", "Glass Meal Prep Container Set", 48.00),
    ("kitchen", "Silicone Baking Mat Duo", 19.00),
    ("kitchen", "Chef Utility Knife 8-Inch", 68.00),
    ("kitchen", "Reusable Cold Brew Pitcher", 36.00),
)


def resolve_demo_database_url(explicit_url: Optional[str] = None) -> str:
    """Resolve DEMO_DATABASE_URL strictly from argument or environment/.env."""
    if explicit_url and explicit_url.strip():
        return explicit_url.strip()

    load_dotenv(BACKEND_PATH / ".env")
    load_dotenv(REPO_ROOT / ".env")

    env_url = os.environ.get("DEMO_DATABASE_URL", "").strip()
    if not env_url:
        raise RuntimeError(
            "DEMO_DATABASE_URL environment variable is required and must not be hardcoded."
        )
    return env_url


def _guard_never_touch_metadata_db(demo_url: str) -> None:
    """Ensure DEMO_DATABASE_URL never points to the metadata database."""
    adapter = get_database_adapter(demo_url)
    demo_path = adapter.resolve_local_file_path(demo_url)

    meta_env_url = os.environ.get("DATABASE_URL", "").strip()
    if meta_env_url:
        if demo_url.strip() == meta_env_url:
            raise RuntimeError(
                "Refusing to seed: DEMO_DATABASE_URL matches metadata DATABASE_URL."
            )
        meta_adapter = get_database_adapter(meta_env_url)
        meta_path = meta_adapter.resolve_local_file_path(meta_env_url)
        if demo_path is not None and meta_path is not None and demo_path == meta_path:
            raise RuntimeError(
                f"Refusing to seed: DEMO_DATABASE_URL resolves to metadata DB file {meta_path}."
            )

    if demo_path is not None and "agentvaultx_meta" in demo_path.name.lower():
        raise RuntimeError(
            f"Refusing to seed metadata database file '{demo_path.name}'."
        )


def seed_demo_database(demo_database_url: Optional[str] = None) -> Dict[str, int]:
    """Idempotently recreate the demo SQLite file and populate all 9 fake delivery tables."""
    resolved_url = resolve_demo_database_url(demo_database_url)
    _guard_never_touch_metadata_db(resolved_url)

    adapter = get_database_adapter(resolved_url)
    adapter.recreate_storage(resolved_url)

    rng = random.Random(20261128)
    base_time = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)

    engine = build_engine(resolved_url)
    try:
        DemoBase.metadata.create_all(bind=engine)
        SessionLocal = sessionmaker(
            bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
        )

        with SessionLocal() as session:
            # 1. Customers (~50 clearly synthetic customer rows)
            customers: List[Customer] = []
            for idx in range(1, TARGET_CUSTOMER_COUNT + 1):
                city = SYNTHETIC_CITIES[(idx - 1) % len(SYNTHETIC_CITIES)]
                customers.append(
                    Customer(
                        full_name=f"Synthetic Customer {idx:03d}",
                        email=f"synthetic.customer.{idx:03d}@example.test",
                        phone=f"+1-555-01{idx - 1:02d}",
                        delivery_address=f"{100 + idx} Sandbox Demo Blvd, Unit {idx}, {city}",
                        city=city,
                        postal_code=f"00{idx:03d}",
                        created_at=base_time - timedelta(days=60 - (idx % 30)),
                    )
                )
            session.add_all(customers)
            session.flush()

            # 2. Products (~30 catalog products) & 3. Inventory (30 warehouse stock rows)
            products: List[Product] = []
            for idx, (category, item_name, price) in enumerate(
                PRODUCT_CATALOG_TEMPLATES[:TARGET_PRODUCT_COUNT], start=1
            ):
                products.append(
                    Product(
                        sku=f"AVX-SKU-{idx:03d}",
                        name=f"{item_name} (Demo #{idx:02d})",
                        category=category,
                        unit_price=price,
                        is_active=True,
                        created_at=base_time - timedelta(days=90),
                    )
                )
            session.add_all(products)
            session.flush()

            warehouses = ("WH-NORTH-1", "WH-CENTRAL-1", "WH-SOUTH-1")
            inventories: List[Inventory] = []
            for idx, prod in enumerate(products):
                inventories.append(
                    Inventory(
                        product_id=prod.id,
                        warehouse_code=warehouses[idx % len(warehouses)],
                        quantity_on_hand=15 + ((idx * 17) % 180),
                        reorder_threshold=10 + ((idx * 3) % 20),
                        updated_at=base_time - timedelta(hours=idx),
                    )
                )
            session.add_all(inventories)

            # 4. Drivers (~20 clearly synthetic courier drivers)
            driver_statuses = ("available", "on_delivery", "offline")
            drivers: List[Driver] = []
            for idx in range(1, TARGET_DRIVER_COUNT + 1):
                drivers.append(
                    Driver(
                        full_name=f"Synthetic Driver {idx:03d}",
                        phone=f"+1-555-02{idx - 1:02d}",
                        license_number=f"FAKE-DL-{idx:04d}",
                        vehicle_plate=f"TEST-VAN-{idx:03d}",
                        rating=round(4.5 + ((idx % 5) * 0.1), 1),
                        status=driver_statuses[idx % len(driver_statuses)],
                        created_at=base_time - timedelta(days=75),
                    )
                )
            session.add_all(drivers)
            session.flush()

            # 5. Orders (~200 orders) & 6. Order Items
            order_statuses = (
                "delivered",
                "delivered",
                "shipped",
                "processing",
                "pending",
                "cancelled",
                "refunded",
            )
            payment_methods = ("card", "wallet", "upi", "cod")

            orders: List[Order] = []
            order_items: List[OrderItem] = []
            shipments: List[Shipment] = []
            payments: List[Payment] = []
            refunds: List[Refund] = []

            for order_idx in range(1, TARGET_ORDER_COUNT + 1):
                cust = customers[(order_idx - 1) % len(customers)]
                status_val = order_statuses[(order_idx - 1) % len(order_statuses)]
                placed_time = base_time - timedelta(
                    days=(TARGET_ORDER_COUNT - order_idx) // 6,
                    hours=order_idx % 24,
                )

                # Choose 1 to 3 distinct products for this order
                num_items = 1 + (order_idx % 3)
                chosen_products = rng.sample(products, k=num_items)

                order_total = 0.0
                pending_lines = []
                for prod in chosen_products:
                    qty = 1 + (rng.randint(0, 2) if prod.unit_price < 100 else 0)
                    line_total = round(prod.unit_price * qty, 2)
                    order_total = round(order_total + line_total, 2)
                    pending_lines.append((prod.id, qty, prod.unit_price, line_total))

                order_obj = Order(
                    customer_id=cust.id,
                    order_status=status_val,
                    total_amount=order_total,
                    shipping_address=cust.delivery_address,
                    placed_at=placed_time,
                    updated_at=placed_time + timedelta(hours=2),
                )
                session.add(order_obj)
                session.flush()
                orders.append(order_obj)

                for prod_id, qty, unit_price, line_total in pending_lines:
                    order_items.append(
                        OrderItem(
                            order_id=order_obj.id,
                            product_id=prod_id,
                            quantity=qty,
                            unit_price=unit_price,
                            line_total=line_total,
                        )
                    )

                # 7. Shipments (created for all non-cancelled orders)
                if status_val != "cancelled":
                    assigned_driver = (
                        None
                        if status_val in ("pending", "processing")
                        else drivers[order_idx % len(drivers)]
                    )
                    ship_status = (
                        "delivered"
                        if status_val in ("delivered", "refunded")
                        else "in_transit"
                        if status_val == "shipped"
                        else "preparing"
                    )
                    est_delivery = placed_time + timedelta(days=3)
                    delivered_time = (
                        placed_time + timedelta(days=2, hours=18)
                        if ship_status == "delivered"
                        else None
                    )
                    shipments.append(
                        Shipment(
                            order_id=order_obj.id,
                            driver_id=assigned_driver.id if assigned_driver else None,
                            tracking_number=f"TRK-FAKE-{order_idx:05d}",
                            shipment_status=ship_status,
                            estimated_delivery_at=est_delivery,
                            delivered_at=delivered_time,
                        )
                    )

                # 8. Payments (one per order; strictly synthetic transaction refs & 0000 last4)
                pay_method = payment_methods[order_idx % len(payment_methods)]
                pay_status = (
                    "refunded"
                    if status_val == "refunded"
                    else "failed"
                    if status_val == "cancelled"
                    else "authorized"
                    if status_val == "pending"
                    else "captured"
                )
                payment_obj = Payment(
                    order_id=order_obj.id,
                    payment_method=pay_method,
                    card_last4="0000" if pay_method == "card" else None,
                    transaction_ref=f"TXN-FAKE-{order_idx:05d}",
                    amount=order_total,
                    payment_status=pay_status,
                    paid_at=None if pay_status == "failed" else placed_time + timedelta(minutes=5),
                )
                session.add(payment_obj)
                session.flush()
                payments.append(payment_obj)

                # 9. Refunds (created for refunded orders plus selected delivered orders)
                if status_val == "refunded" or (status_val == "delivered" and order_idx % 19 == 0):
                    refund_state = "processed" if status_val == "refunded" else "requested"
                    refunds.append(
                        Refund(
                            order_id=order_obj.id,
                            payment_id=payment_obj.id,
                            amount=order_total,
                            reason=(
                                "Synthetic high-value refund review case"
                                if order_total >= 200.0
                                else "Synthetic minor item return request"
                            ),
                            refund_status=refund_state,
                            requested_at=placed_time + timedelta(days=4),
                            processed_at=(
                                placed_time + timedelta(days=5)
                                if refund_state == "processed"
                                else None
                            ),
                        )
                    )

            session.add_all(order_items)
            session.add_all(shipments)
            session.add_all(refunds)
            session.commit()

            counts = {
                "customers": session.execute(select(func.count(Customer.id))).scalar_one(),
                "products": session.execute(select(func.count(Product.id))).scalar_one(),
                "inventory": session.execute(select(func.count(Inventory.id))).scalar_one(),
                "drivers": session.execute(select(func.count(Driver.id))).scalar_one(),
                "orders": session.execute(select(func.count(Order.id))).scalar_one(),
                "order_items": session.execute(select(func.count(OrderItem.id))).scalar_one(),
                "shipments": session.execute(select(func.count(Shipment.id))).scalar_one(),
                "payments": session.execute(select(func.count(Payment.id))).scalar_one(),
                "refunds": session.execute(select(func.count(Refund.id))).scalar_one(),
            }
            return counts
    finally:
        engine.dispose()


def main() -> int:
    try:
        counts = seed_demo_database()
    except Exception as exc:
        print(f"Error seeding demo delivery database: {exc}", file=sys.stderr)
        return 1

    print(
        f"Demo delivery database recreated cleanly ({len(DEMO_ALL_TABLES)} tables; "
        f"sensitive={sorted(SENSITIVE_TABLES)})."
    )
    for table_name, count in counts.items():
        print(f"  - {table_name}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
