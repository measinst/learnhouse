"""Add user_external_identity for provider-stable sign-in identities

Revision ID: d8e9f0a1b2c3
Revises: c7d8e9f0a1b2
Create Date: 2026-12-04 12:00:00.000000

Backs Microsoft Entra ID sign-in: a Microsoft login is resolved by tenant id +
object id, not by email. Chains onto the current head (c7d8e9f0a1b2) so the
graph stays a single linear head.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'd8e9f0a1b2c3'
down_revision: Union[str, None] = 'c7d8e9f0a1b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'user_external_identity',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column(
            'user_id',
            sa.Integer(),
            sa.ForeignKey('user.id', ondelete='CASCADE'),
            nullable=False,
        ),
        sa.Column('provider', sa.String(), nullable=False),
        sa.Column('issuer', sa.String(), nullable=False),
        sa.Column('subject', sa.String(), nullable=False),
        sa.Column('email_at_link', sa.String(), nullable=False, server_default=''),
        sa.Column('creation_date', sa.String(), nullable=False, server_default=''),
        sa.Column('last_login_at', sa.String(), nullable=True),
    )
    # One account per external identity, and one identity per account and
    # provider. Both are what make the linking rule hold under concurrency.
    op.create_index(
        'ix_user_external_identity_subject',
        'user_external_identity',
        ['provider', 'issuer', 'subject'],
        unique=True,
    )
    op.create_index(
        'ix_user_external_identity_user_provider',
        'user_external_identity',
        ['user_id', 'provider'],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index('ix_user_external_identity_user_provider', table_name='user_external_identity')
    op.drop_index('ix_user_external_identity_subject', table_name='user_external_identity')
    op.drop_table('user_external_identity')
