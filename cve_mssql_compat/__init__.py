"""Minimal sqlite3-compatible facade for cve-bin-tool, backed by SQL Server."""
from .dbapi import (
    connect, Connection, Cursor, Row,
    Error, DatabaseError, IntegrityError, OperationalError,
    ProgrammingError, NotSupportedError,
)
from .version import __version__

apilevel = "2.0"
threadsafety = 1
paramstyle = "qmark"

__all__ = [
    "connect", "Connection", "Cursor", "Row", "Error", "DatabaseError",
    "IntegrityError", "OperationalError", "ProgrammingError", "NotSupportedError",
]
