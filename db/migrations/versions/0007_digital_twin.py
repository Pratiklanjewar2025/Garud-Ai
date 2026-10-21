"""Phase 05 Digital Twin UI exploration, state graph and interaction replay."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0007_digital_twin"
down_revision = "0006_runtime"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ui_explorations",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False, unique=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("schema_version", sa.Text, nullable=False, server_default="1.0.0"),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("reason", sa.Text),
        sa.Column("root_state_id", UUID(as_uuid=True)),
        sa.Column("screens_visited", sa.Integer, nullable=False, server_default="0"),
        sa.Column("screens_attempted", sa.Integer, nullable=False, server_default="0"),
        sa.Column("transitions_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("budget", JSONB, nullable=False),
        sa.Column("coverage", JSONB, nullable=False),
        sa.Column("gaps", JSONB, nullable=False),
        sa.Column("tool_versions", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending','running','completed','partial','failed','unsupported','skipped')",
            name="ck_ui_exploration_status",
        ),
    )
    op.create_index("ix_ui_explorations_case_created", "ui_explorations", ["case_id", "created_at"])

    op.create_table(
        "ui_states",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("state_hash", sa.String(64), nullable=False),
        sa.Column("activity", sa.Text, nullable=False),
        sa.Column("role", sa.Text, nullable=False),
        sa.Column("screenshot_evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id")),
        sa.Column("ui_xml_evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id")),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("coverage_status", sa.Text, nullable=False),
        sa.Column("structure_summary", JSONB, nullable=False),
        sa.Column("elements", JSONB, nullable=False),
        sa.Column("is_launcher", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("is_exported", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ui_states_run_hash", "ui_states", ["run_id", "state_hash"])

    op.create_table(
        "ui_transitions",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("source_state_id", UUID(as_uuid=True), sa.ForeignKey("ui_states.id"), nullable=False),
        sa.Column("target_state_id", UUID(as_uuid=True), sa.ForeignKey("ui_states.id"), nullable=False),
        sa.Column("action", JSONB, nullable=False),
        sa.Column("event_range", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ui_transitions_run_source", "ui_transitions", ["run_id", "source_state_id"])


def downgrade():
    op.drop_table("ui_transitions")
    op.drop_table("ui_states")
    op.drop_table("ui_explorations")

