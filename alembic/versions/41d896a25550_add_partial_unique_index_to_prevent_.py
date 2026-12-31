"""add partial unique index to prevent concurrent duplicate instance creation

Revision ID: 41d896a25550
Revises: d57f5e4edc39
Create Date: 2026-12-31 05:36:53.854897

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import orchestrator.models  # UTCDateTime columns autogenerate as orchestrator.models.UTCDateTime(...)


# revision identifiers, used by Alembic.
revision: str = '41d896a25550'
down_revision: Union[str, Sequence[str], None] = 'd57f5e4edc39'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # Before the new unique index can be created, resolve any duplicate
    # live rows the race this index closes may have already produced --
    # keep the most recently created non-destroyed row per (team_id,
    # box_id), mark any older ones DESTROYED. A bare CREATE UNIQUE INDEX
    # would otherwise fail outright on a DB that already has duplicates.
    op.execute(
        """
        UPDATE instances
        SET status = 'DESTROYED', destroyed_at = COALESCE(destroyed_at, CURRENT_TIMESTAMP)
        WHERE status != 'DESTROYED'
          AND id NOT IN (
              SELECT id FROM (
                  SELECT id,
                         ROW_NUMBER() OVER (
                             PARTITION BY team_id, box_id
                             ORDER BY created_at DESC
                         ) AS rn
                  FROM instances
                  WHERE status != 'DESTROYED'
              ) ranked
              WHERE rn = 1
          )
        """
    )
    op.create_index(
        "ix_instances_team_box_live",
        "instances",
        ["team_id", "box_id"],
        unique=True,
        sqlite_where=sa.text("status != 'DESTROYED'"),
        postgresql_where=sa.text("status != 'DESTROYED'"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_instances_team_box_live", table_name="instances")
