"""Investigation Side-by-Side Comparisons.

Revision ID: 0014_investigation_comparisons
Revises: 0013_threat_feeds_and_memory
Create Date: 2026-10-23
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0014_investigation_comparisons"
down_revision = "0013_threat_feeds_and_memory"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "investigation_comparisons",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("base_investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("schema_version", sa.Text, nullable=False, server_default="1.0.0"),
        sa.Column("status", sa.Text, nullable=False, server_default="completed"),
        sa.Column("comparison_data", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("case_id", "base_investigation_id", "target_investigation_id", name="uq_investigation_comparison_pair"),
    )
    op.create_index(
        "ix_comparisons_case_id",
        "investigation_comparisons",
        ["case_id"],
    )
    op.create_index(
        "ix_comparisons_pair",
        "investigation_comparisons",
        ["base_investigation_id", "target_investigation_id"],
    )
    op.create_index(
        "ix_comparisons_created_at",
        "investigation_comparisons",
        ["created_at"],
    )

    # Update investigation_reports format check constraint to allow 'pdf'
    op.drop_constraint("ck_report_format", "investigation_reports", type_="check")
    op.create_check_constraint(
        "ck_report_format",
        "investigation_reports",
        "format IN ('json', 'html', 'markdown', 'pdf')",
    )


def downgrade():
    op.drop_constraint("ck_report_format", "investigation_reports", type_="check")
    op.create_check_constraint(
        "ck_report_format",
        "investigation_reports",
        "format IN ('json', 'html', 'markdown')",
    )
    op.drop_table("investigation_comparisons")

