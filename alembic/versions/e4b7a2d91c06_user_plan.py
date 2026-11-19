"""users.plan: the display-only subscription plan, ``free`` for every existing account

Revision ID: e4b7a2d91c06
Revises: b6e3a9d1c5f7
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

revision: str = "e4b7a2d91c06"
down_revision: Union[str, Sequence[str], None] = "b6e3a9d1c5f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("plan", sa.String(), server_default="free", nullable=False))
    op.create_check_constraint("ck_users_plan_known", "users", "plan IN ('free', 'pro')")


def downgrade() -> None:
    op.drop_constraint("ck_users_plan_known", "users", type_="check")
    op.drop_column("users", "plan")
