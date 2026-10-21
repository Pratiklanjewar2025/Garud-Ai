"""Remote runner leases and versioned runtime observations."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0006_runtime"
down_revision = "0005_code_analysis"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("dynamic_jobs",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False, unique=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("status", sa.Text, nullable=False), sa.Column("reason", sa.Text),
        sa.Column("profile_sha256", sa.String(64), nullable=False),
        sa.Column("runner_id", sa.Text), sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True)),
        sa.Column("deadline_at", sa.DateTime(timezone=True)),
        sa.Column("attempt", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('pending','leased','running','completed','partial','failed','unsupported','cancelled')", name="ck_dynamic_job_status"))
    op.create_index("ix_dynamic_jobs_status_created", "dynamic_jobs", ["status", "created_at"])
    op.create_table("runtime_results",
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("schema_version", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False), sa.Column("reason", sa.Text),
        sa.Column("environment", JSONB, nullable=False), sa.Column("coverage", JSONB, nullable=False),
        sa.Column("install_status", sa.Text, nullable=False), sa.Column("launch_status", sa.Text, nullable=False),
        sa.Column("gaps", JSONB, nullable=False),
        sa.Column("tool_versions", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("behavior_events",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("event_type", sa.Text, nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.Text, nullable=False), sa.Column("payload", JSONB, nullable=False),
        sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), nullable=False))
    op.create_index("ix_behavior_run_time", "behavior_events", ["run_id", "observed_at"])
    op.create_table("network_observations",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("protocol", sa.Text, nullable=False),
        sa.Column("destination_ip", sa.Text), sa.Column("destination_port", sa.Integer),
        sa.Column("dns_name", sa.Text), sa.Column("http_metadata", JSONB, nullable=False),
        sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), nullable=False))
    op.create_index("ix_network_run_time", "network_observations", ["run_id", "observed_at"])


def downgrade():
    op.drop_table("network_observations")
    op.drop_table("behavior_events")
    op.drop_table("runtime_results")
    op.drop_table("dynamic_jobs")
