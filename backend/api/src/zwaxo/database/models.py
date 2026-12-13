
"""
Central registration point for all ZWAXO database models.

Import model classes here as they are created so Alembic
can discover them through Base.metadata.
"""

from zwaxo.database.session import Base

__all__ = ["Base"]
 