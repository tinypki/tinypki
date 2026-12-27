"""webhooks about expiring certificates, and expiry dates apart from each other (TinyPKI 4.3)

Revision ID: 4002
Revises: 4001
Create Date: 2026-12-27

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '4002'
down_revision: Union[str, Sequence[str], None] = '4001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tinyblueprint', sa.Column('spread_expiry', sa.Boolean(), nullable=False, server_default='true'))
    op.add_column('tinyblueprint', sa.Column('expiry_webhook', sa.JSON(none_as_null=True), nullable=True))
    op.create_table(
        'expirynotice',
        sa.Column('webhook', sa.String(), primary_key=True),
        sa.Column('fingerprint_sha256', sa.String(), primary_key=True),
        sa.Column('before_seconds', sa.BigInteger(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table('expirynotice')
    op.drop_column('tinyblueprint', 'expiry_webhook')
    op.drop_column('tinyblueprint', 'spread_expiry')
