"""until when the index can be relied on, for gateway-dmz

A new revision needs its number in gateway-dmz/store.go too: gateway-dmz only works with the schema that it was written for.

Revision ID: 5001
Revises: 5000
Create Date: 2026-12-28

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '5001'
down_revision: Union[str, Sequence[str], None] = '5000'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'indexfreshness',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('fresh_until', sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table('indexfreshness')
