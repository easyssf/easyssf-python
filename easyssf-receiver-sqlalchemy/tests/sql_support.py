"""What the tests of the stores share."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Engine
from sqlalchemy.ext.asyncio import AsyncEngine

from easyssf.core.sql import Operations

__all__ = ["TestDatabase"]


@dataclass
class TestDatabase:
    """A database of the tests."""

    __test__ = False

    name: str
    operations: Operations
    engine: Engine | AsyncEngine

    @property
    def changeable(self) -> bool:
        """Whether the database compares identifiers inexactly by default and has statements
        that change that: MySQL and MariaDB."""
        return self.name in ("mysql", "mariadb")

    def other_operations(self) -> Operations:
        """Operations of a second instance of the application on the same database."""
        return Operations(self.engine)
