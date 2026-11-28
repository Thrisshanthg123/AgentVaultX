"""SQLAlchemy 2.x schema for the protected demo delivery database (delivery_demo.db).

Kept on an isolated DeclarativeBase (`DemoBase`) so AgentVaultX metadata migrations
(`agentvaultx_meta.db`) never mix with target demo database tables.
"""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.database import NAMING_CONVENTION
from app.domain_config import DEMO_ALL_TABLES, SENSITIVE_TABLES

DEMO_TABLES = tuple(sorted(DEMO_ALL_TABLES))
DEMO_SENSITIVE_TABLES = tuple(sorted(SENSITIVE_TABLES))


def demo_utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DemoBase(DeclarativeBase):
    """Isolated declarative base for the demo online delivery database."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Customer(DemoBase):
    """SENSITIVE TABLE: Fake customer profiles and delivery addresses."""

    __tablename__ = "customers"
    __table_args__ = (
        UniqueConstraint("email", name="uq_customers_email"),
        Index("ix_customers_email", "email"),
        Index("ix_customers_city", "city"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    phone: Mapped[str] = mapped_column(String(32), nullable=False)
    delivery_address: Mapped[str] = mapped_column(Text, nullable=False)
    city: Mapped[str] = mapped_column(String(64), nullable=False)
    postal_code: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow
    )

    orders: Mapped[List["Order"]] = relationship("Order", back_populates="customer")


class Product(DemoBase):
    """Catalog products sold on the demo delivery platform."""

    __tablename__ = "products"
    __table_args__ = (
        UniqueConstraint("sku", name="uq_products_sku"),
        CheckConstraint("unit_price >= 0", name="non_negative_product_price"),
        Index("ix_products_sku", "sku"),
        Index("ix_products_category", "category"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sku: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    unit_price: Mapped[float] = mapped_column(Float, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow
    )

    inventory_record: Mapped[Optional["Inventory"]] = relationship(
        "Inventory", back_populates="product", uselist=False
    )


class Inventory(DemoBase):
    """Warehouse stock levels managed by inventory-agent."""

    __tablename__ = "inventory"
    __table_args__ = (
        UniqueConstraint("product_id", name="uq_inventory_product_id"),
        CheckConstraint("quantity_on_hand >= 0", name="non_negative_inventory_qty"),
        CheckConstraint("reorder_threshold >= 0", name="non_negative_reorder_threshold"),
        Index("ix_inventory_product_id", "product_id"),
        Index("ix_inventory_warehouse_code", "warehouse_code"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    product_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("products.id", ondelete="RESTRICT"), nullable=False
    )
    warehouse_code: Mapped[str] = mapped_column(String(32), nullable=False)
    quantity_on_hand: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reorder_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow, onupdate=demo_utcnow
    )

    product: Mapped["Product"] = relationship("Product", back_populates="inventory_record")


class Driver(DemoBase):
    """SENSITIVE TABLE: Fake courier driver identities and license details."""

    __tablename__ = "drivers"
    __table_args__ = (
        UniqueConstraint("license_number", name="uq_drivers_license_number"),
        CheckConstraint("rating >= 0 AND rating <= 5", name="valid_driver_rating"),
        CheckConstraint(
            "status IN ('available', 'on_delivery', 'offline')",
            name="valid_driver_status",
        ),
        Index("ix_drivers_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    phone: Mapped[str] = mapped_column(String(32), nullable=False)
    license_number: Mapped[str] = mapped_column(String(64), nullable=False)
    vehicle_plate: Mapped[str] = mapped_column(String(32), nullable=False)
    rating: Mapped[float] = mapped_column(Float, nullable=False, default=4.8)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="available")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow
    )

    shipments: Mapped[List["Shipment"]] = relationship("Shipment", back_populates="driver")


class Order(DemoBase):
    """Customer delivery orders queried by support-agent."""

    __tablename__ = "orders"
    __table_args__ = (
        CheckConstraint(
            "order_status IN ('pending', 'processing', 'shipped', 'delivered', 'cancelled', 'refunded')",
            name="valid_order_status",
        ),
        CheckConstraint("total_amount >= 0", name="non_negative_order_total"),
        Index("ix_orders_customer_id", "customer_id"),
        Index("ix_orders_order_status", "order_status"),
        Index("ix_orders_placed_at", "placed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    customer_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("customers.id", ondelete="RESTRICT"), nullable=False
    )
    order_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    total_amount: Mapped[float] = mapped_column(Float, nullable=False)
    shipping_address: Mapped[str] = mapped_column(Text, nullable=False)
    placed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow, onupdate=demo_utcnow
    )

    customer: Mapped["Customer"] = relationship("Customer", back_populates="orders")
    items: Mapped[List["OrderItem"]] = relationship(
        "OrderItem", back_populates="order", cascade="all, delete-orphan"
    )
    shipment: Mapped[Optional["Shipment"]] = relationship(
        "Shipment", back_populates="order", uselist=False
    )
    payment: Mapped[Optional["Payment"]] = relationship(
        "Payment", back_populates="order", uselist=False
    )
    refunds: Mapped[List["Refund"]] = relationship("Refund", back_populates="order")


class OrderItem(DemoBase):
    """Line items within a customer order."""

    __tablename__ = "order_items"
    __table_args__ = (
        CheckConstraint("quantity > 0", name="positive_order_item_qty"),
        CheckConstraint("unit_price >= 0", name="non_negative_item_unit_price"),
        CheckConstraint("line_total >= 0", name="non_negative_item_line_total"),
        Index("ix_order_items_order_id", "order_id"),
        Index("ix_order_items_product_id", "product_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("orders.id", ondelete="CASCADE"), nullable=False
    )
    product_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("products.id", ondelete="RESTRICT"), nullable=False
    )
    quantity: Mapped[int] = mapped_column(Integer, nullable=False)
    unit_price: Mapped[float] = mapped_column(Float, nullable=False)
    line_total: Mapped[float] = mapped_column(Float, nullable=False)

    order: Mapped["Order"] = relationship("Order", back_populates="items")
    product: Mapped["Product"] = relationship("Product")


class Shipment(DemoBase):
    """Order delivery shipment tracking queried by support-agent."""

    __tablename__ = "shipments"
    __table_args__ = (
        UniqueConstraint("order_id", name="uq_shipments_order_id"),
        UniqueConstraint("tracking_number", name="uq_shipments_tracking_number"),
        CheckConstraint(
            "shipment_status IN ('preparing', 'in_transit', 'out_for_delivery', 'delivered', 'delayed')",
            name="valid_shipment_status",
        ),
        Index("ix_shipments_order_id", "order_id"),
        Index("ix_shipments_driver_id", "driver_id"),
        Index("ix_shipments_shipment_status", "shipment_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("orders.id", ondelete="RESTRICT"), nullable=False
    )
    driver_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("drivers.id", ondelete="SET NULL"), nullable=True
    )
    tracking_number: Mapped[str] = mapped_column(String(64), nullable=False)
    shipment_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="preparing"
    )
    estimated_delivery_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    delivered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    order: Mapped["Order"] = relationship("Order", back_populates="shipment")
    driver: Mapped[Optional["Driver"]] = relationship("Driver", back_populates="shipments")


class Payment(DemoBase):
    """SENSITIVE TABLE: Fake payment transactions associated with orders."""

    __tablename__ = "payments"
    __table_args__ = (
        UniqueConstraint("order_id", name="uq_payments_order_id"),
        UniqueConstraint("transaction_ref", name="uq_payments_transaction_ref"),
        CheckConstraint(
            "payment_method IN ('card', 'upi', 'wallet', 'cod')",
            name="valid_payment_method",
        ),
        CheckConstraint(
            "payment_status IN ('authorized', 'captured', 'failed', 'refunded')",
            name="valid_payment_status",
        ),
        CheckConstraint("amount >= 0", name="non_negative_payment_amount"),
        Index("ix_payments_order_id", "order_id"),
        Index("ix_payments_payment_status", "payment_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("orders.id", ondelete="RESTRICT"), nullable=False
    )
    payment_method: Mapped[str] = mapped_column(String(32), nullable=False)
    card_last4: Mapped[Optional[str]] = mapped_column(String(4), nullable=True)
    transaction_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    payment_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="captured"
    )
    paid_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    order: Mapped["Order"] = relationship("Order", back_populates="payment")
    refunds: Mapped[List["Refund"]] = relationship("Refund", back_populates="payment")


class Refund(DemoBase):
    """Refund requests updated by refund-agent (large amounts require admin approval)."""

    __tablename__ = "refunds"
    __table_args__ = (
        CheckConstraint("amount > 0", name="positive_refund_amount"),
        CheckConstraint(
            "refund_status IN ('requested', 'approved', 'processed', 'rejected')",
            name="valid_refund_status",
        ),
        Index("ix_refunds_order_id", "order_id"),
        Index("ix_refunds_payment_id", "payment_id"),
        Index("ix_refunds_refund_status", "refund_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("orders.id", ondelete="RESTRICT"), nullable=False
    )
    payment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("payments.id", ondelete="RESTRICT"), nullable=False
    )
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    refund_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="requested"
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=demo_utcnow
    )
    processed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    order: Mapped["Order"] = relationship("Order", back_populates="refunds")
    payment: Mapped["Payment"] = relationship("Payment", back_populates="refunds")
