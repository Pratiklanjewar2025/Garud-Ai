"""Enable pgvector for later versioned feature tables."""
from alembic import op

revision = "0003_pgvector"
down_revision = "0002_intake_pipeline"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")


def downgrade():
    op.execute("DROP EXTENSION IF EXISTS vector")
