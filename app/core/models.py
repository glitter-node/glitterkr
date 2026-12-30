# pylint: disable=not-callable,too-many-lines
"""
app.core.models Docstring
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import func as sa_func
from sqlalchemy import text
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.core.db_types import UTCDateTime


class AdminAuditLog(Base):
    __tablename__ = "admin_audit_logs"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    actor_user_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    target_user_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detail: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_log_event_type_created_at", "event_type", "created_at"),
        Index("ix_audit_log_user_id_created_at", "user_id", "created_at"),
        Index("ix_audit_log_ip_created_at", "ip", "created_at"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql"),
        primary_key=True,
        autoincrement=True,
    )
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    user_id: Mapped[int | None] = mapped_column(
        BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql"),
        nullable=True,
    )
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    ua: Mapped[str | None] = mapped_column(String(255), nullable=True)
    path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    method: Mapped[str | None] = mapped_column(String(10), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        server_default=sa_func.now(),
    )


class EventLog(Base):
    __tablename__ = "event_log"
    __table_args__ = (
        Index("ix_event_log_occurred_at", "occurred_at"),
        Index("ix_event_log_actor_occurred_at", "actor", "occurred_at"),
        Index("ix_event_log_action_occurred_at", "action", "occurred_at"),
        Index(
            "ix_event_log_object_type_object_id_occurred_at",
            "object_type",
            "object_id",
            "occurred_at",
        ),
        Index("ix_event_log_request_id", "request_id"),
        Index("ix_event_log_trace_id", "trace_id"),
    )

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str] = mapped_column(String(128), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trace_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    ua: Mapped[str | None] = mapped_column(String(255), nullable=True)
    payload_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tags: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)


class ObjectTruth(Base):
    __tablename__ = "object_truth"
    __table_args__ = (
        Index("ix_object_truth_updated_at", "updated_at"),
        Index("ix_object_truth_last_event_id", "last_event_id"),
    )

    object_type: Mapped[str] = mapped_column(String(64), primary_key=True)
    object_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_event_id: Mapped[str] = mapped_column(String(36), nullable=False)
    payload_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tags: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)


class AuditDigest5m(Base):
    __tablename__ = "audit_digest_5m"
    __table_args__ = (
        Index("ix_audit_digest_5m_event_type_bucket_start", "event_type", "bucket_start"),
        Index("ix_audit_digest_5m_bucket_start_event_type", "bucket_start", "event_type"),
        Index("ix_audit_digest_5m_ip_key_bucket_start", "ip_key", "bucket_start"),
        Index("ix_audit_digest_5m_user_id_key_bucket_start", "user_id_key", "bucket_start"),
    )

    bucket_start: Mapped[datetime] = mapped_column(DateTime, primary_key=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(50), primary_key=True, nullable=False)
    ip_key: Mapped[str] = mapped_column(String(45), primary_key=True, nullable=False, server_default="")
    user_id_key: Mapped[int] = mapped_column(
        BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql"),
        primary_key=True,
        nullable=False,
        server_default=text("0"),
    )
    path_key: Mapped[str] = mapped_column(String(255), primary_key=True, nullable=False, server_default="")
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_id: Mapped[int | None] = mapped_column(
        BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql"),
        nullable=True,
    )
    path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    count: Mapped[int] = mapped_column(
        Integer().with_variant(mysql.INTEGER(unsigned=True), "mysql"),
        nullable=False,
        server_default=text("0"),
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class AuditBlockCandidate(Base):
    __tablename__ = "audit_block_candidates"
    __table_args__ = (
        UniqueConstraint("rule_key", "status", name="uq_abc_rule_status"),
        Index("ix_abc_status_last_seen", "status", "last_seen_at"),
        Index("ix_abc_ip_status", "ip_key", "status"),
        Index("ix_abc_status_priority_last_seen", "status", "priority", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger()
        .with_variant(mysql.BIGINT(unsigned=True), "mysql")
        .with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    ip_key: Mapped[str] = mapped_column(String(45), nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    event_types: Mapped[str] = mapped_column(String(255), nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="open", index=True)
    decided_by_user_id: Mapped[int | None] = mapped_column(
        BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql"),
        nullable=True,
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)
    rule_key: Mapped[str] = mapped_column(String(200), nullable=False)


class Album(Base):
    __tablename__ = "albums"
    __table_args__ = (
        UniqueConstraint("category", "slug", name="uq_albums_category_slug"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(160), nullable=False, index=True)

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    visibility: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default="public", index=True
    )

    cover_item_id: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), onupdate=sa_func.now(), nullable=False
    )

    items: Mapped[list["AlbumItem"]] = relationship(
        "AlbumItem",
        back_populates="album",
        cascade="all, delete-orphan",
        passive_deletes=True,
        foreign_keys="AlbumItem.album_id",
    )


class AlbumItem(Base):
    __tablename__ = "album_items"
    __table_args__ = (
        UniqueConstraint("album_id", "sort_order", name="uq_album_items_album_sort"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    album_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("albums.id", ondelete="CASCADE"), nullable=False, index=True
    )

    kind: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    description: Mapped[str] = mapped_column(Text, nullable=False)

    taken_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime())
    sort_order: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", index=True
    )

    is_public: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="1", index=True
    )

    original_relpath: Mapped[str] = mapped_column(String(512), nullable=False)
    thumb_relpath: Mapped[Optional[str]] = mapped_column(String(512))

    mime_type: Mapped[str] = mapped_column(
        String(128), nullable=False, server_default=""
    )
    file_ext: Mapped[str] = mapped_column(String(32), nullable=False, server_default="")
    file_size: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default="0"
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, server_default="")

    width: Mapped[Optional[int]] = mapped_column(Integer)
    height: Mapped[Optional[int]] = mapped_column(Integer)
    duration_sec: Mapped[Optional[float]] = mapped_column(Float)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), onupdate=sa_func.now(), nullable=False
    )

    album: Mapped["Album"] = relationship(
        "Album", back_populates="items", foreign_keys=[album_id]
    )


class EmailVerification(Base):
    __tablename__ = "email_verifications"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    user_no: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.no", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    purpose: Mapped[str] = mapped_column(
        String(32), default="signup", server_default="signup"
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, index=True
    )
    used: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now()
    )

    user: Mapped["User"] = relationship("User", back_populates="verification_tokens")


class GuestServiceRequest(Base):
    __tablename__ = "guest_service_requests"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )

    ticket_no: Mapped[str] = mapped_column(
        String(32), unique=True, nullable=False, index=True
    )

    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    requester_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    overview: Mapped[str] = mapped_column(Text, nullable=False)
    budget_hint: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    timeline_hint: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    request_python_hosting: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    python_hosting_domain: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    python_hosting_requirements: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )

    request_php_hosting: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    php_hosting_domain: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    php_hosting_requirements: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    request_secondary_dns: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    secondary_dns_zones: Mapped[Optional[str]] = mapped_column(
        String(500), nullable=True
    )
    secondary_dns_requirements: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True
    )

    request_mail: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    mail_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mail_requirements: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    request_other: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    other_requirements: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="new",
        server_default="new",
        index=True,
    )

    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
        index=True,
    )

    services: Mapped[list["GuestServiceRequestService"]] = relationship(
        "GuestServiceRequestService",
        back_populates="request",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    events: Mapped[list["GuestServiceRequestEvent"]] = relationship(
        "GuestServiceRequestEvent",
        back_populates="request",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    outgoing_emails: Mapped[list["OutgoingEmail"]] = relationship(
        "OutgoingEmail",
        back_populates="request",
        passive_deletes=True,
    )


class GuestServiceCode(str, Enum):
    python_hosting = "python_hosting"
    php_hosting = "php_hosting"
    secondary_dns = "secondary_dns"
    mail = "mail"
    other = "other"


class GuestServiceRequestService(Base):
    __tablename__ = "guest_service_request_services"
    __table_args__ = (
        UniqueConstraint("request_no", "service_code", name="uq_gsr_service"),
        Index("ix_gsr_service_request_no", "request_no"),
        Index("ix_gsr_service_code", "service_code"),
        Index("ix_gsr_service_requested", "requested"),
        Index("ix_gsr_service_updated_at", "updated_at"),
    )

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    request_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("guest_service_requests.no", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    service_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )

    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    zones: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requirements: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
    )

    request: Mapped["GuestServiceRequest"] = relationship(
        "GuestServiceRequest", back_populates="services"
    )


class GuestServiceRequestEvent(Base):
    __tablename__ = "guest_service_request_events"
    __table_args__ = (
        Index("ix_gsr_event_request_no", "request_no"),
        Index("ix_gsr_event_type", "event_type"),
        Index("ix_gsr_event_created_at", "created_at"),
    )

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    request_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("guest_service_requests.no", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)

    actor_user_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    template_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    template_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )

    request: Mapped["GuestServiceRequest"] = relationship(
        "GuestServiceRequest", back_populates="events"
    )

    outgoing_emails: Mapped[list["OutgoingEmail"]] = relationship(
        "OutgoingEmail",
        back_populates="event",
        passive_deletes=True,
        foreign_keys="OutgoingEmail.event_no",
    )


class OutgoingEmail(Base):
    __tablename__ = "outgoing_emails"
    __table_args__ = (
        Index("ix_oe_request_no", "request_no"),
        Index("ix_oe_event_no", "event_no"),
        Index("ix_oe_status", "status"),
        Index("ix_oe_kind", "kind"),
        Index("ix_oe_created_at", "created_at"),
    )

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    request_no: Mapped[Optional[int]] = mapped_column(
        BigInteger,
        ForeignKey("guest_service_requests.no", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_no: Mapped[Optional[int]] = mapped_column(
        BigInteger,
        ForeignKey("guest_service_request_events.no", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    to_email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    body_html: Mapped[str] = mapped_column(Text, nullable=False)

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="queued",
        server_default="queued",
        index=True,
    )
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
    )

    request: Mapped["GuestServiceRequest"] = relationship(
        "GuestServiceRequest", back_populates="outgoing_emails"
    )
    event: Mapped[Optional["GuestServiceRequestEvent"]] = relationship(
        "GuestServiceRequestEvent",
        back_populates="outgoing_emails",
        foreign_keys=[event_no],
    )


class PasskeyCredential(Base):
    __tablename__ = "passkey_credentials"
    __table_args__ = (
        UniqueConstraint("user_no", "credential_id", name="uq_passkey_credentials_user_cred"),
        Index("ix_passkey_credentials_user_no", "user_no"),
        Index("ix_passkey_credentials_credential_id", "credential_id"),
        Index("ix_passkey_credentials_active", "is_active"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_no: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.no", ondelete="CASCADE"), nullable=False, index=True
    )
    credential_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), server_default=sa_func.now(), nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)


class AlbumCategory(str, Enum):
    photo = "photo"
    media = "media"
    project = "project"
    archive = "archive"


class AlbumVisibility(str, Enum):
    public = "public"
    private = "private"
    unlisted = "unlisted"


class AlbumItemKind(str, Enum):
    photo = "photo"
    video = "video"
    audio = "audio"
    file = "file"


class PasskeyCallbackNonce(Base):
    __tablename__ = "passkey_callback_nonce"
    __table_args__ = (
        Index("idx_expires_at", "expires_at"),
    )

    nonce_hash: Mapped[bytes] = mapped_column(
        LargeBinary(32),
        primary_key=True,
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
    )

class PasskeyState(Base):
    __tablename__ = "passkey_state"
    __table_args__ = (
        Index("idx_expires_at", "expires_at"),
    )

    state_hash: Mapped[bytes] = mapped_column(
        LargeBinary(32),
        primary_key=True,
        nullable=False,
    )
    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )
    mode: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        index=True,
    )
    challenge_b64: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
    )


class PhotoBook(Base):
    __tablename__ = "photobooks"
    __table_args__ = (UniqueConstraint("album_id", name="uq_photobooks_album_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    album_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("albums.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    theme: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default="default"
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), onupdate=sa_func.now(), nullable=False
    )


class PhotoBookPage(Base):
    __tablename__ = "photobook_pages"
    __table_args__ = (
        UniqueConstraint("photobook_id", "page_no", name="uq_photobook_pages_no"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    photobook_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("photobooks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    page_no: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    layout_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now(), onupdate=sa_func.now(), nullable=False
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    user_no: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.no", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))
    user_agent: Mapped[Optional[str]] = mapped_column(String(255))
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, index=True
    )
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), server_default=sa_func.now()
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime())

    user: Mapped["User"] = relationship("User", back_populates="refresh_tokens")


class TempAccess(Base):
    __tablename__ = "temp_access"

    __table_args__ = (
        Index("ix_temp_access_email", "email"),
        Index("ix_temp_access_token_hash", "token_hash"),
        Index("ix_temp_access_expires_at", "expires_at"),
        Index("ix_temp_access_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    purpose: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'temp_access'")
    )
    target_path: Mapped[str] = mapped_column(String(512), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False
    )
    used: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("0")
    )
    used_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(), nullable=True
    )
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, server_default=sa_func.now()
    )


class UploadGrant(Base):
    __tablename__ = "upload_grants"

    __table_args__ = (
        Index("ix_upload_grants_expires_at", "expires_at"),
        Index("ix_upload_grants_user_purpose", "user_no", "purpose"),
        Index("ix_upload_grants_used_expires", "used", "expires_at"),
        Index("ix_upload_grants_created_at", "created_at"),
    )

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    user_no: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.no", ondelete="CASCADE"), nullable=False
    )

    purpose: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'upload'")
    )

    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    allowed_prefix: Mapped[str] = mapped_column(String(512), nullable=False)
    allowed_mimes: Mapped[str] = mapped_column(String(255), nullable=False)
    max_bytes: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )

    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False
    )

    used: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("0")
    )
    used_at: Mapped[Optional[datetime]] = mapped_column(
        UTCDateTime(), nullable=True
    )

    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(
        UTCDateTime(), nullable=True
    )

    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, server_default=sa_func.now()
    )

    user: Mapped["User"] = relationship("User", back_populates="upload_grants")


class User(Base):
    __tablename__ = "users"

    no: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=True, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    user_email: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    is_verified: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="0"
    )
    is_superadmin: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="0"
    )
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")

    display_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    avatar_image: Mapped[str | None] = mapped_column(String(255), nullable=True)
    avatar_icon: Mapped[str | None] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime())

    verification_tokens: Mapped[list["EmailVerification"]] = relationship(
        "EmailVerification",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        "RefreshToken",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    upload_grants: Mapped[list["UploadGrant"]] = relationship(
        "UploadGrant",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class WorkContract(Base):
    __tablename__ = "work_contracts"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    project_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("work_projects.no", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    requester_no: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.no", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    developer_no: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.no", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    offer_no: Mapped[Optional[int]] = mapped_column(
        BigInteger,
        ForeignKey("work_offers.no", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    total_amount: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default="active",
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
        index=True,
    )

    project: Mapped["WorkProject"] = relationship(
        "WorkProject", back_populates="contracts"
    )
    requester: Mapped["User"] = relationship("User", foreign_keys=[requester_no])
    developer: Mapped["User"] = relationship("User", foreign_keys=[developer_no])
    offer: Mapped[Optional["WorkOffer"]] = relationship(
        "WorkOffer", back_populates="contract"
    )
    reviews: Mapped[list["WorkReviewResult"]] = relationship(
        "WorkReviewResult",
        back_populates="contract",
        cascade="all, delete-orphan",
    )


class WorkOffer(Base):
    __tablename__ = "work_offers"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    project_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("work_projects.no", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    developer_no: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.no", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    message: Mapped[str] = mapped_column(Text, nullable=False)
    proposed_budget: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    proposed_duration_weeks: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="pending",
        server_default="pending",
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
        index=True,
    )

    project: Mapped["WorkProject"] = relationship(
        "WorkProject", back_populates="offers"
    )
    developer: Mapped["User"] = relationship("User")
    contract: Mapped[Optional["WorkContract"]] = relationship(
        "WorkContract",
        back_populates="offer",
        uselist=False,
    )


class WorkProject(Base):
    __tablename__ = "work_projects"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    requester_no: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.no", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description_raw: Mapped[str] = mapped_column(Text, nullable=False)
    description_structured: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    stack_tags: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    difficulty_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    budget_min: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    budget_max: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    duration_min_weeks: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    duration_max_weeks: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="draft",
        server_default="draft",
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        onupdate=sa_func.now(),
        nullable=False,
        index=True,
    )

    requester: Mapped["User"] = relationship("User")
    offers: Mapped[list["WorkOffer"]] = relationship(
        "WorkOffer",
        back_populates="project",
        cascade="all, delete-orphan",
    )
    contracts: Mapped[list["WorkContract"]] = relationship(
        "WorkContract",
        back_populates="project",
        cascade="all, delete-orphan",
    )


class WorkReviewResult(Base):
    __tablename__ = "work_review_results"

    no: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True, index=True
    )
    contract_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("work_contracts.no", ondelete="CASCADE"),
        index=True,
    )
    project_no: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("work_projects.no", ondelete="CASCADE"),
        index=True,
    )
    reviewer_no: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.no", ondelete="RESTRICT"),
        index=True,
    )

    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    security_issues: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        server_default=sa_func.now(),
        nullable=False,
        index=True,
    )

    contract: Mapped["WorkContract"] = relationship(
        "WorkContract", back_populates="reviews"
    )
