"""Add rotating refresh tokens."""

from alembic import op

from app.db.models import RefreshToken

revision = "0002_refresh_tokens"
down_revision = "0001_initial_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    RefreshToken.__table__.create(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    RefreshToken.__table__.drop(bind=op.get_bind(), checkfirst=True)
