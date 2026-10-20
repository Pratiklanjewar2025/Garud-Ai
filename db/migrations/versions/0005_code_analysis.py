"""Phase 03 code analysis, software inventory and vetted matches."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0005_code_analysis"
down_revision = "0004_static_profile"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("code_results",
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("schema_version", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("reason", sa.Text),
        sa.Column("decompilers", JSONB, nullable=False),
        sa.Column("capabilities", JSONB, nullable=False),
        sa.Column("evasion", JSONB, nullable=False),
        sa.Column("native_libraries", JSONB, nullable=False),
        sa.Column("libraries", JSONB, nullable=False),
        sa.Column("vulnerabilities", JSONB, nullable=False),
        sa.Column("vulnerability_status", sa.Text, nullable=False),
        sa.Column("source_mapping", JSONB, nullable=False),
        sa.Column("gaps", JSONB, nullable=False),
        sa.Column("tool_versions", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('completed','partial','failed','unsupported','skipped')", name="ck_code_status"))
    op.create_index("ix_code_case_created", "code_results", ["case_id", "created_at"])
    op.create_table("libraries",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("purl", sa.Text), sa.Column("version", sa.Text),
        sa.Column("license", sa.Text),
        sa.Column("source_confidence", sa.Text, nullable=False),
        sa.Column("detection_confidence", sa.Float, nullable=False),
        sa.Column("source_locator", JSONB, nullable=False),
        sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "name", "version", name="uq_library_run_name_version"))
    op.create_index("ix_libraries_sample", "libraries", ["sample_id"])
    op.create_table("vulnerabilities",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("library_id", UUID(as_uuid=True), sa.ForeignKey("libraries.id"), nullable=False),
        sa.Column("vuln_id", sa.Text, nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("matched_version", sa.Text, nullable=False),
        sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "library_id", "vuln_id", name="uq_vuln_run_library_id"))


def downgrade():
    op.drop_table("vulnerabilities")
    op.drop_table("libraries")
    op.drop_table("code_results")
