"""Initial core metadata contract; Phase 1 applies this to PostgreSQL."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0001_core_contract"
down_revision = None
branch_labels = None
depends_on = None


def uid():
    return sa.Column("id", UUID(as_uuid=True), primary_key=True)


def timestamps():
    return [sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False)]


def upgrade():
    op.create_table("users", uid(), sa.Column("email", sa.Text, nullable=False, unique=True),
                    sa.Column("password_hash", sa.Text, nullable=False),
                    sa.Column("role", sa.Text, nullable=False), sa.Column("active", sa.Boolean, nullable=False),
                    *timestamps(), sa.CheckConstraint("role = 'investigator'", name="ck_users_role"))
    op.create_table("cases", uid(), sa.Column("owner_id", UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
                    sa.Column("case_no", sa.Text, nullable=False, unique=True), sa.Column("title", sa.Text, nullable=False),
                    sa.Column("status", sa.Text, nullable=False), *timestamps())
    op.create_index("ix_cases_owner_id", "cases", ["owner_id"])
    op.create_table("apk_samples", uid(), sa.Column("sha256", sa.String(64), nullable=False, unique=True),
                    sa.Column("sha1", sa.String(40)), sa.Column("md5", sa.String(32)),
                    sa.Column("object_key", sa.Text, nullable=False), sa.Column("size", sa.BigInteger, nullable=False),
                    sa.Column("package_name", sa.Text), sa.Column("manifest_json", JSONB), *timestamps(),
                    sa.CheckConstraint("size >= 0", name="ck_samples_size"))
    op.create_table("investigations", uid(), sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
                    sa.Column("latest_run_id", UUID(as_uuid=True)), sa.Column("status", sa.Text, nullable=False),
                    sa.Column("coverage_status", sa.Text, nullable=False), *timestamps(),
                    sa.CheckConstraint("status IN ('queued','intake','static','dynamic','correlation','scored','reported','partial','failed','cancelled')", name="ck_investigations_status"),
                    sa.CheckConstraint("coverage_status IN ('not_run','partial','complete','unknown')", name="ck_investigations_coverage"))
    op.create_index("ix_investigations_case_created", "investigations", ["case_id", "created_at"])
    op.create_table("analysis_runs", uid(), sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
                    sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id"), nullable=False),
                    sa.Column("analyzer_profile", sa.Text, nullable=False), sa.Column("tool_versions", JSONB, nullable=False),
                    sa.Column("sandbox_profile", sa.Text), sa.Column("trace_id", sa.Text, nullable=False),
                    sa.Column("status", sa.Text, nullable=False), sa.Column("started_at", sa.DateTime(timezone=True)),
                    sa.Column("ended_at", sa.DateTime(timezone=True)), *timestamps(),
                    sa.CheckConstraint("status IN ('pending','running','completed','partial','failed','unsupported','skipped')", name="ck_runs_status"))
    op.create_index("ix_runs_investigation_created", "analysis_runs", ["investigation_id", "created_at"])
    op.create_foreign_key("fk_investigations_latest_run", "investigations", "analysis_runs", ["latest_run_id"], ["id"])
    op.create_table("analysis_stage_runs", uid(), sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("stage", sa.Text, nullable=False), sa.Column("state", sa.Text, nullable=False),
                    sa.Column("retry_no", sa.Integer, nullable=False), sa.Column("error_code", sa.Text),
                    sa.Column("coverage_status", sa.Text, nullable=False), *timestamps(),
                    sa.UniqueConstraint("run_id", "stage", "retry_no", name="uq_stage_attempt"),
                    sa.CheckConstraint("state IN ('pending','running','completed','partial','failed','unsupported','skipped')", name="ck_stage_state"))
    op.create_table("evidence_artifacts", uid(), sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("schema_version", sa.Text, nullable=False), sa.Column("kind", sa.Text, nullable=False),
                    sa.Column("observation_kind", sa.Text, nullable=False), sa.Column("sha256", sa.String(64), nullable=False),
                    sa.Column("byte_length", sa.BigInteger, nullable=False), sa.Column("mime", sa.Text, nullable=False),
                    sa.Column("object_key", sa.Text, nullable=False), sa.Column("source_tool", sa.Text, nullable=False),
                    sa.Column("tool_version", sa.Text, nullable=False), sa.Column("source_locator", JSONB, nullable=False),
                    sa.Column("chain_event_id", UUID(as_uuid=True)), sa.Column("validation_result", sa.Text, nullable=False),
                    *timestamps(), sa.CheckConstraint("byte_length >= 0", name="ck_evidence_length"))
    op.create_index("ix_evidence_run", "evidence_artifacts", ["run_id"])
    op.create_index("ix_evidence_sha256", "evidence_artifacts", ["sha256"])
    op.create_table("findings", uid(), sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("schema_version", sa.Text, nullable=False), sa.Column("rule_id", sa.Text, nullable=False),
                    sa.Column("title", sa.Text, nullable=False), sa.Column("observation_kind", sa.Text, nullable=False),
                    sa.Column("status", sa.Text, nullable=False), sa.Column("severity", sa.Text, nullable=False),
                    sa.Column("confidence", sa.Numeric(4, 3), nullable=False),
                    sa.Column("tool_version", sa.Text, nullable=False), sa.Column("explanation", sa.Text, nullable=False),
                    sa.Column("limitations", JSONB, nullable=False), *timestamps(),
                    sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_findings_confidence"))
    op.create_index("ix_findings_run_severity", "findings", ["run_id", "severity"])
    op.create_table("finding_evidence", sa.Column("finding_id", UUID(as_uuid=True), sa.ForeignKey("findings.id"), primary_key=True),
                    sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), primary_key=True),
                    sa.Column("relevance", sa.Numeric(4, 3), nullable=False))
    op.create_table("iocs", uid(), sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
                    sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("schema_version", sa.Text, nullable=False), sa.Column("kind", sa.Text, nullable=False),
                    sa.Column("canonical_value", sa.Text, nullable=False), sa.Column("source_kind", sa.Text, nullable=False),
                    sa.Column("verification_status", sa.Text, nullable=False), sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
                    *timestamps())
    op.create_index("ix_iocs_kind_value", "iocs", ["kind", "canonical_value"])
    op.create_table("ioc_observations", uid(), sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
                    sa.Column("ioc_id", UUID(as_uuid=True), sa.ForeignKey("iocs.id"), nullable=False),
                    sa.Column("evidence_id", UUID(as_uuid=True), sa.ForeignKey("evidence_artifacts.id"), nullable=False),
                    sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False), *timestamps())
    op.create_table("audit_events", uid(), sa.Column("actor_id", UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
                    sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id")), sa.Column("action", sa.Text, nullable=False),
                    sa.Column("resource_type", sa.Text, nullable=False), sa.Column("resource_id", UUID(as_uuid=True), nullable=False),
                    sa.Column("metadata", JSONB, nullable=False), *timestamps())
    op.create_index("ix_audit_case_created", "audit_events", ["case_id", "created_at"])


def downgrade():
    for table in ("audit_events", "ioc_observations", "iocs", "finding_evidence", "findings",
                  "evidence_artifacts", "analysis_stage_runs"):
        op.drop_table(table)
    op.drop_constraint("fk_investigations_latest_run", "investigations", type_="foreignkey")
    for table in ("analysis_runs", "investigations", "apk_samples", "cases", "users"):
        op.drop_table(table)
