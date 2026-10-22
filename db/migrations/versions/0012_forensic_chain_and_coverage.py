"""Phase 10 Forensic chain of custody, differential runs, coverage matrix, and replay manifests."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0012_forensic_chain_and_coverage"
down_revision = "0011_campaign_and_risk"
branch_labels = None
depends_on = None


def upgrade():
    # 1. Custody Events table (append-only cryptographic custody log)
    op.create_table(
        "custody_events",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True),
        sa.Column("artifact_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("actor_id", UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("action", sa.Text, nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("before_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("after_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("previous_event_digest", sa.String(64), nullable=True),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.Column("environment_fingerprint", JSONB, nullable=False, server_default="{}"),
        sa.Column("tool_versions", JSONB, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_custody_events_case_occurred", "custody_events", ["case_id", "occurred_at"])
    op.create_index("ix_custody_events_investigation", "custody_events", ["investigation_id"])
    op.create_index("ix_custody_events_artifact", "custody_events", ["artifact_id"])

    # 2. Differential Results table (comparative profile runs & evasion detection)
    op.create_table(
        "differential_results",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("comparison_profile", sa.Text, nullable=False),
        sa.Column("run_a_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("run_b_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="completed"),
        sa.Column("differences", JSONB, nullable=False, server_default="[]"),
        sa.Column("evasion_assessment", JSONB, nullable=False, server_default="{}"),
        sa.Column("environment_notes", JSONB, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('completed', 'partial', 'unsupported')",
            name="ck_diff_status",
        ),
    )
    op.create_index("ix_differential_results_inv_created", "differential_results", ["investigation_id", "created_at"])

    # 3. Coverage Results table (forensic coverage matrix & denominator metrics)
    op.create_table(
        "coverage_results",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("coverage_percentage", sa.Numeric(5, 2), nullable=False, server_default="0.00"),
        sa.Column("denominator_definition", sa.Text, nullable=False),
        sa.Column("metrics", JSONB, nullable=False, server_default="{}"),
        sa.Column("failed_stages", JSONB, nullable=False, server_default="[]"),
        sa.Column("unavailable_instrumentation", JSONB, nullable=False, server_default="[]"),
        sa.Column("next_recommended_checks", JSONB, nullable=False, server_default="[]"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("coverage_percentage >= 0 AND coverage_percentage <= 100", name="ck_coverage_percentage"),
    )
    op.create_index("ix_coverage_results_inv_created", "coverage_results", ["investigation_id", "created_at"])

    # 4. Replay Manifests table (reproducible execution parameters and action recordings)
    op.create_table(
        "replay_manifests",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("apk_sha256", sa.String(64), nullable=False),
        sa.Column("emulator_image", sa.Text, nullable=False),
        sa.Column("analysis_profile", sa.Text, nullable=False),
        sa.Column("ruleset_version", sa.Text, nullable=False),
        sa.Column("seed", sa.BigInteger, nullable=False, server_default="42"),
        sa.Column("actions", JSONB, nullable=False, server_default="[]"),
        sa.Column("report_generation_inputs", JSONB, nullable=False, server_default="{}"),
        sa.Column("status", sa.Text, nullable=False, server_default="recorded"),
        sa.Column("reproducible", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("deviations", JSONB, nullable=False, server_default="[]"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('recorded', 'queued', 'replaying', 'completed', 'unsupported')",
            name="ck_replay_status",
        ),
    )
    op.create_index("ix_replay_manifests_inv_created", "replay_manifests", ["investigation_id", "created_at"])


def downgrade():
    op.drop_table("replay_manifests")
    op.drop_table("coverage_results")
    op.drop_table("differential_results")
    op.drop_table("custody_events")
