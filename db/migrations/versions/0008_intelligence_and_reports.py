"""Phase 06 Threat intelligence, IOC enrichment, MITRE ATT&CK mapping and AI investigation reports."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0008_intelligence_and_reports"
down_revision = "0007_digital_twin"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "investigation_reports",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("schema_version", sa.Text, nullable=False, server_default="1.0.0"),
        sa.Column("report_type", sa.Text, nullable=False),
        sa.Column("format", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("risk_score", sa.Integer, nullable=False),
        sa.Column("risk_severity", sa.Text, nullable=False),
        sa.Column("summary", sa.Text, nullable=False),
        sa.Column("executive_summary", sa.Text, nullable=False),
        sa.Column("ai_insights", JSONB, nullable=False),
        sa.Column("attack_matrix", JSONB, nullable=False),
        sa.Column("ioc_summary", JSONB, nullable=False),
        sa.Column("limitations", JSONB, nullable=False),
        sa.Column("evidence_manifest", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("report_type IN ('executive', 'technical')", name="ck_report_type"),
        sa.CheckConstraint("format IN ('json', 'html', 'markdown')", name="ck_report_format"),
        sa.CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_report_risk_score"),
        sa.CheckConstraint("risk_severity IN ('info', 'low', 'medium', 'high', 'critical')", name="ck_report_risk_severity"),
    )
    op.create_index("ix_reports_case_created", "investigation_reports", ["case_id", "created_at"])
    op.create_index("ix_reports_run_type", "investigation_reports", ["run_id", "report_type"])

    op.create_table(
        "threat_intel_cache",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("ioc_kind", sa.Text, nullable=False),
        sa.Column("canonical_value", sa.Text, nullable=False),
        sa.Column("provider", sa.Text, nullable=False),
        sa.Column("verdict", sa.Text, nullable=False),
        sa.Column("threat_family", sa.Text),
        sa.Column("metadata", JSONB, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("verdict IN ('clean', 'suspicious', 'malicious', 'unknown')", name="ck_intel_verdict"),
        sa.UniqueConstraint("ioc_kind", "canonical_value", "provider", name="uq_intel_cache_key"),
    )
    op.create_index("ix_threat_intel_kind_val", "threat_intel_cache", ["ioc_kind", "canonical_value"])


def downgrade():
    op.drop_table("threat_intel_cache")
    op.drop_table("investigation_reports")

