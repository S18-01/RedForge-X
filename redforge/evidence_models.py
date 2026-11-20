from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from redforge.pg_models import Base


class CanonicalFindingRecord(Base):
    __tablename__ = "canonical_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    host_address: Mapped[str] = mapped_column(
        ForeignKey("hosts.address"), nullable=False
    )
    component_key: Mapped[str] = mapped_column(String(512), nullable=False)
    vulnerability_key: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FindingObservationRecord(Base):
    __tablename__ = "finding_observations"

    __table_args__ = (
        UniqueConstraint("finding_id", "import_sha256", "source", "observation_hash"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("canonical_findings.id"), nullable=False
    )
    import_sha256: Mapped[str] = mapped_column(
        ForeignKey("imports.sha256"), nullable=False
    )
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    source_finding_id: Mapped[str] = mapped_column(String(255), nullable=False)
    observation_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
