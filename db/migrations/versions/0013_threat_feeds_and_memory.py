"""Live Threat Feeds and Expanded Threat Memory Knowledge Bank.

Revision ID: 0013_threat_feeds_and_memory
Revises: 0012_forensic_chain_and_coverage
Create Date: 2026-10-22
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0013_threat_feeds_and_memory"
down_revision = "0012_forensic_chain_and_coverage"
branch_labels = None
depends_on = None


def upgrade():
    # 1. Threat Feed Indicators table (curated global threat feeds: MalwareBazaar, URLhaus, AbuseIPDB)
    op.create_table(
        "threat_feed_indicators",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("provider", sa.Text, nullable=False),
        sa.Column("indicator_type", sa.Text, nullable=False),
        sa.Column("indicator_value", sa.Text, nullable=False),
        sa.Column("threat_family", sa.Text, nullable=True),
        sa.Column("threat_type", sa.Text, nullable=True),
        sa.Column("severity", sa.Text, nullable=False, server_default="high"),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False, server_default="0.900"),
        sa.Column("tags", JSONB, nullable=False, server_default="[]"),
        sa.Column("feed_version", sa.Text, nullable=False, server_default="v1"),
        sa.Column("raw_metadata", JSONB, nullable=False, server_default="{}"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("provider", "indicator_type", "indicator_value", name="uq_threat_feed_provider_indicator"),
    )
    op.create_index(
        "ix_threat_feed_type_val",
        "threat_feed_indicators",
        ["indicator_type", "indicator_value"],
    )
    op.create_index(
        "ix_threat_feed_val",
        "threat_feed_indicators",
        ["indicator_value"],
    )
    op.create_index(
        "ix_threat_feed_provider",
        "threat_feed_indicators",
        ["provider"],
    )

    # 2. Threat Feed Sync Runs (audit log of synchronization runs)
    op.create_table(
        "threat_feed_sync_runs",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("provider", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default="running"),
        sa.Column("indicators_added", sa.Integer, nullable=False, server_default="0"),
        sa.Column("indicators_updated", sa.Integer, nullable=False, server_default="0"),
        sa.Column("total_indicators", sa.Integer, nullable=False, server_default="0"),
        sa.Column("duration_seconds", sa.Numeric(6, 2), nullable=True),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_threat_feed_sync_provider_created",
        "threat_feed_sync_runs",
        ["provider", "created_at"],
    )

    # 3. Threat Memory Knowledge Bank (pgvector continuous variant learning & feedback)
    op.execute(
        """
        CREATE TABLE threat_memory_bank (
            id UUID PRIMARY KEY,
            sample_id UUID REFERENCES apk_samples(id) ON DELETE SET NULL,
            investigation_id UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
            sample_sha256 TEXT NOT NULL,
            package_name TEXT NOT NULL,
            feature_vector vector(64) NOT NULL,
            malware_family TEXT,
            threat_actor TEXT,
            verdict TEXT NOT NULL DEFAULT 'malicious',
            confidence NUMERIC(4, 3) NOT NULL DEFAULT 0.900,
            behavioral_traits JSONB NOT NULL DEFAULT '[]',
            analyst_notes TEXT NOT NULL DEFAULT '',
            source_trigger TEXT NOT NULL DEFAULT 'analyst_confirmation',
            created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        );
        """
    )
    op.create_index("ix_threat_memory_sample_sha", "threat_memory_bank", ["sample_sha256"])
    op.create_index("ix_threat_memory_package", "threat_memory_bank", ["package_name"])
    op.create_index("ix_threat_memory_investigation", "threat_memory_bank", ["investigation_id"])
    op.create_index("ix_threat_memory_case", "threat_memory_bank", ["case_id"])
    op.execute(
        "CREATE INDEX ix_threat_memory_vector_hnsw ON threat_memory_bank USING hnsw (feature_vector vector_cosine_ops);"
    )


def downgrade():
    op.drop_table("threat_memory_bank")
    op.drop_table("threat_feed_sync_runs")
    op.drop_table("threat_feed_indicators")

