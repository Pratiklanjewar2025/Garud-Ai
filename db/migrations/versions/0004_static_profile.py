"""Phase 02 structural results and finding locators."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0004_static_profile"
down_revision = "0003_pgvector"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("findings", sa.Column("source_locator", JSONB))
    op.create_table("static_results",
                    sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), primary_key=True),
                    sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
                    sa.Column("schema_version", sa.Text, nullable=False),
                    sa.Column("status", sa.Text, nullable=False), sa.Column("reason", sa.Text),
                    sa.Column("metadata", JSONB, nullable=False), sa.Column("permissions", JSONB, nullable=False),
                    sa.Column("components", JSONB, nullable=False), sa.Column("resources", JSONB, nullable=False),
                    sa.Column("signing", JSONB, nullable=False), sa.Column("indicators", JSONB, nullable=False),
                    sa.Column("gaps", JSONB, nullable=False), sa.Column("tool_versions", JSONB, nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
                    sa.CheckConstraint("status IN ('completed','partial','failed','unsupported','skipped')", name="ck_static_status"))
    op.create_index("ix_static_case_created", "static_results", ["case_id", "created_at"])
    op.create_table("certificates",
                    sa.Column("id", UUID(as_uuid=True), primary_key=True),
                    sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
                    sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("scheme", sa.Text, nullable=False), sa.Column("fingerprint_sha256", sa.String(64), nullable=False),
                    sa.Column("subject", sa.Text, nullable=False), sa.Column("issuer", sa.Text, nullable=False),
                    sa.Column("valid_from", sa.DateTime(timezone=True)), sa.Column("valid_until", sa.DateTime(timezone=True)),
                    sa.Column("verification_status", sa.Text, nullable=False),
                    sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id")),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                    sa.UniqueConstraint("run_id", "fingerprint_sha256", name="uq_certificate_run_fingerprint"))
    op.create_index("ix_certificates_sample", "certificates", ["sample_id"])


def downgrade():
    op.drop_table("certificates")
    op.drop_table("static_results")
    op.drop_column("findings", "source_locator")
