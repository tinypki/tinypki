"""headers of clients that a service gets besides the usual ones

A new revision needs its number in gateway-dmz/store.go too: gateway-dmz only works with the schema that it was written for.

Revision ID: 5002
Revises: 5001
Create Date: 2026-12-29

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '5002'
down_revision: Union[str, Sequence[str], None] = '5001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('service', sa.Column('extra_headers', sa.JSON(), server_default='[]', nullable=False))


def downgrade() -> None:
    op.drop_column('service', 'extra_headers')
