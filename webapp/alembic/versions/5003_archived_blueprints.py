"""blueprints that aren't used for anything new

A new revision needs its number in gateway-dmz/store.go too: gateway-dmz only works with the schema that it was written for.

Revision ID: 5003
Revises: 5002
Create Date: 2027-01-01

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '5003'
down_revision: Union[str, Sequence[str], None] = '5002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tinyblueprint', sa.Column('archived', sa.Boolean(), server_default='false', nullable=False))


def downgrade() -> None:
    op.drop_column('tinyblueprint', 'archived')
