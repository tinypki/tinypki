"""audit events (TinyPKI 4.1)

Revision ID: 4001
Revises: 4000
Create Date: 2026-12-26

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '4001'
down_revision: Union[str, Sequence[str], None] = '4000'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'auditevent',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('time', sa.DateTime(), nullable=False),
        sa.Column('event', sa.String(), nullable=False),
        sa.Column('by', sa.String()),
        sa.Column('client', sa.String()),
        sa.Column('request_id', sa.String()),
        sa.Column('details', sa.JSON(), nullable=False),
    )
    op.create_index('ix_auditevent_time', 'auditevent', ['time'])


def downgrade() -> None:
    op.drop_table('auditevent')
