"""Phase 08 Cybersecurity RAG documents, pgvector embeddings, and multi-agent AI investigations."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0010_rag_and_multi_agent"
down_revision = "0009_malware_dna_and_memory"
branch_labels = None
depends_on = None


def upgrade():
    # 1. RAG Documents Table with 384-dimensional pgvector embeddings
    op.execute(
        """
        CREATE TABLE rag_documents (
            id UUID PRIMARY KEY,
            case_id UUID REFERENCES cases(id) ON DELETE CASCADE,
            run_id UUID REFERENCES analysis_runs(id) ON DELETE CASCADE,
            doc_type TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            embedding vector(384) NOT NULL,
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        );
        """
    )
    op.execute("CREATE INDEX ix_rag_documents_case_id ON rag_documents (case_id);")
    op.execute("CREATE INDEX ix_rag_documents_doc_type ON rag_documents (doc_type);")
    op.execute(
        "CREATE INDEX ix_rag_documents_embedding_hnsw ON rag_documents USING hnsw (embedding vector_cosine_ops);"
    )

    # 2. Multi-Agent AI Investigations Table
    op.create_table(
        "ai_investigations",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", UUID(as_uuid=True), sa.ForeignKey("analysis_runs.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("orchestrator_plan", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("claims", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("threat_attribution", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("campaign_correlation", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("rag_citations", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("model_provenance", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ai_investigations_investigation_id", "ai_investigations", ["investigation_id"])
    op.create_index("ix_ai_investigations_case_id", "ai_investigations", ["case_id"])

    # 3. Investigation Q&A Table
    op.create_table(
        "investigation_qa",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("investigation_id", UUID(as_uuid=True), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", UUID(as_uuid=True), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("analyst_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("answer", sa.Text(), nullable=False),
        sa.Column("cited_evidence_ids", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("cited_finding_ids", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("1.0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_investigation_qa_investigation_id", "investigation_qa", ["investigation_id"])
    op.create_index("ix_investigation_qa_case_id", "investigation_qa", ["case_id"])


def downgrade():
    op.drop_table("investigation_qa")
    op.drop_table("ai_investigations")
    op.drop_table("rag_documents")

