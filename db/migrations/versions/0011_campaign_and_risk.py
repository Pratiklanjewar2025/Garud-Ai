"""Phase 09 Campaign correlation, graph relations, exfiltration intelligence, and explainable risk scoring."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0011_campaign_and_risk"
down_revision = "0010_rag_and_multi_agent"
branch_labels = None
depends_on = None


def upgrade():
    # 1. Campaign Clusters table
    op.create_table(
        "campaign_clusters",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("cluster_name", sa.Text, nullable=False),
        sa.Column("cluster_type", sa.Text, nullable=False),
        sa.Column("threat_actor", sa.Text, nullable=False, server_default="TA-UNKNOWN"),
        sa.Column("actor_name", sa.Text, nullable=False, server_default="Unknown Threat Actor"),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False, server_default="0.500"),
        sa.Column("shared_infrastructure", JSONB, nullable=False, server_default="{}"),
        sa.Column("member_count", sa.Integer, nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "cluster_type IN ('shared_c2', 'shared_cert', 'dna_lineage', 'multi_vector')",
            name="ck_cluster_type",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_cluster_confidence"),
    )
    op.create_index("ix_campaign_clusters_actor", "campaign_clusters", ["threat_actor"])
    op.create_index("ix_campaign_clusters_created", "campaign_clusters", ["created_at"])

    # 2. Campaign Members table
    op.create_table(
        "campaign_members",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("cluster_id", UUID(as_uuid=True), sa.ForeignKey("campaign_clusters.id", ondelete="CASCADE"), nullable=False),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("sample_id", UUID(as_uuid=True), sa.ForeignKey("apk_samples.id"), nullable=False),
        sa.Column("role", sa.Text, nullable=False, server_default="variant"),
        sa.Column("correlation_score", sa.Numeric(4, 3), nullable=False, server_default="0.850"),
        sa.Column("evidence_ids", JSONB, nullable=False, server_default="[]"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("cluster_id", "investigation_id", name="uq_cluster_member"),
        sa.CheckConstraint(
            "role IN ('seed', 'variant', 'infrastructure_match', 'correlated')",
            name="ck_campaign_member_role",
        ),
        sa.CheckConstraint("correlation_score >= 0 AND correlation_score <= 1", name="ck_member_correlation_score"),
    )
    op.create_index("ix_campaign_members_cluster", "campaign_members", ["cluster_id"])
    op.create_index("ix_campaign_members_investigation", "campaign_members", ["investigation_id"])

    # 3. Investigation Risk Scores table
    op.create_table(
        "investigation_risk_scores",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=False),
        sa.Column("score", sa.Integer, nullable=False),
        sa.Column("severity", sa.Text, nullable=False),
        sa.Column("completeness_score", sa.Integer, nullable=False),
        sa.Column("factors", JSONB, nullable=False, server_default="[]"),
        sa.Column("exfiltration_hypothesis", JSONB, nullable=False, server_default="{}"),
        sa.Column("confidence_breakdown", JSONB, nullable=False, server_default="{}"),
        sa.Column("analyst_overrides", JSONB, nullable=False, server_default="[]"),
        sa.Column("model_version", sa.Text, nullable=False, server_default="risk_engine/v1.0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("score >= 0 AND score <= 100", name="ck_risk_score_range"),
        sa.CheckConstraint("completeness_score >= 0 AND completeness_score <= 100", name="ck_completeness_score_range"),
        sa.CheckConstraint("severity IN ('info', 'low', 'medium', 'high', 'critical')", name="ck_risk_severity_enum"),
    )
    op.create_index("ix_risk_scores_case", "investigation_risk_scores", ["case_id"])
    op.create_index("ix_risk_scores_severity", "investigation_risk_scores", ["severity"])

    # 4. Graph Edges table (for storing explicit multi-entity relational graph)
    op.create_table(
        "graph_edges",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id"), nullable=True),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id"), nullable=True),
        sa.Column("source_id", sa.Text, nullable=False),
        sa.Column("target_id", sa.Text, nullable=False),
        sa.Column("source_type", sa.Text, nullable=False),
        sa.Column("target_type", sa.Text, nullable=False),
        sa.Column("relationship", sa.Text, nullable=False),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False, server_default="1.000"),
        sa.Column("uncertainty", sa.Numeric(4, 3), nullable=False, server_default="0.000"),
        sa.Column("evidence_ids", JSONB, nullable=False, server_default="[]"),
        sa.Column("metadata", JSONB, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_edge_confidence"),
        sa.CheckConstraint("uncertainty >= 0 AND uncertainty <= 1", name="ck_edge_uncertainty"),
    )
    op.create_index("ix_graph_edges_source", "graph_edges", ["source_id"])
    op.create_index("ix_graph_edges_target", "graph_edges", ["target_id"])
    op.create_index("ix_graph_edges_case", "graph_edges", ["case_id"])


def downgrade():
    op.drop_table("graph_edges")
    op.drop_table("investigation_risk_scores")
    op.drop_table("campaign_members")
    op.drop_table("campaign_clusters")

