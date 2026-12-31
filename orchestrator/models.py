import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    create_engine,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker
from sqlalchemy.types import TypeDecorator

from . import config


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """SQLite silently drops tzinfo on DateTime(timezone=True) round-trips
    -- confirmed empirically in the sibling ctf-platform service: write a
    timezone-aware UTC datetime, read it back in a fresh session, tzinfo
    is None, same wall-clock value. Left naive, expires_at serializes to
    JSON with no 'Z'/offset suffix, and a browser's `new Date(...)` then
    parses it as LOCAL time instead of UTC -- for any player not in
    UTC+0, the computed "remaining time" is wrong by their own UTC
    offset (the actual root cause behind instances appearing already
    expired). Every aware datetime this app ever constructs is already
    UTC (utcnow() above is the only thing that builds one), so
    re-attaching UTC tzinfo on read is correct and sufficient."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value


class Base(DeclarativeBase):
    pass


class InstanceStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    ERROR = "error"
    DESTROYED = "destroyed"


class Instance(Base):
    __tablename__ = "instances"
    __table_args__ = (
        # Enforces idempotent create: only one non-destroyed instance per
        # (team_id, box_id) at a time. A plain UniqueConstraint is NOT
        # enough on its own (it would also forbid re-provisioning after
        # destroy), hence the partial index. This closes a real race:
        # concurrent create_instance calls for the same (team_id, box_id)
        # each read "no existing row" before any of them commits, so the
        # application-level check in api/instances.py alone let all of
        # them through to provision their own separate container
        # (confirmed: 3 concurrent requests produced 3 distinct host
        # ports, 2 of which then failed/timed out). Whichever INSERT
        # commits first now wins the index; the rest raise IntegrityError,
        # which create_instance catches and resolves by returning the
        # winner instead of also provisioning.
        Index(
            "ix_instances_team_box_live",
            "team_id",
            "box_id",
            unique=True,
            sqlite_where=text("status != 'DESTROYED'"),
            postgresql_where=text("status != 'DESTROYED'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    team_id: Mapped[int] = mapped_column(Integer, index=True)
    box_id: Mapped[str] = mapped_column(String(128), index=True)
    backend: Mapped[str] = mapped_column(String(32))
    network_name: Mapped[str] = mapped_column(String(128))
    status: Mapped[InstanceStatus] = mapped_column(Enum(InstanceStatus), default=InstanceStatus.PENDING)
    entry_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    entry_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # [{service_name, container_port, host_port, protocol}, ...] -- every
    # published front-door port, not just the single "entry" one above.
    # Several boxes (noob-orientation-server, master-two-offices,
    # veteran-aftermath, legendary-ferrymans-relay) publish a second port
    # (commonly SSH alongside HTTP) that entry_port alone discarded.
    # Nullable/absent for any instance provisioned before this column
    # existed. See backends/base.py's PortBinding.
    ports: Mapped[list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    destroyed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    hosts: Mapped[list["InstanceHost"]] = relationship(back_populates="instance", cascade="all, delete-orphan")


class InstanceHost(Base):
    __tablename__ = "instance_hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    instance_id: Mapped[str] = mapped_column(String(36), ForeignKey("instances.id"), index=True)
    service_name: Mapped[str] = mapped_column(String(64))
    container_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    internal_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_front_door: Mapped[bool] = mapped_column(Boolean, default=False)

    instance: Mapped[Instance] = relationship(back_populates="hosts")


_engine = create_engine(config.DATABASE_URL, connect_args={"check_same_thread": False} if config.DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)


def init_db() -> None:
    """Bring the database to the latest Alembic revision, creating it
    from scratch if it doesn't exist yet. Replaces the old bare
    create_all(), which only ever added whole new tables -- a later
    column added to an existing table silently never reached an
    already-running deployment's database."""
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    command.upgrade(cfg, "head")


def get_session() -> Session:
    return SessionLocal()
