"""Link Stripe customers and resumable Checkout sessions to accounts."""

import sqlalchemy as sa

from alembic import op

revision = "bee74f1a93d2"
down_revision = "e4b7a2d91c06"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("stripe_customer_id", sa.String(), nullable=True))
    op.add_column("users", sa.Column("stripe_checkout_session_id", sa.String(), nullable=True))
    op.create_unique_constraint("uq_users_stripe_customer_id", "users", ["stripe_customer_id"])


def downgrade() -> None:
    op.drop_constraint("uq_users_stripe_customer_id", "users", type_="unique")
    op.drop_column("users", "stripe_checkout_session_id")
    op.drop_column("users", "stripe_customer_id")
