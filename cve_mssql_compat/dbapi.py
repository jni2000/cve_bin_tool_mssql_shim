from __future__ import annotations

import os
import re
from collections.abc import Iterator
from typing import Any, Callable

from .credentials import CredentialError, file_connection_string
from .translator import translate
from .routing import logical_database_name, sql_server_database_for, with_database


class Error(Exception): pass
class DatabaseError(Error): pass
class IntegrityError(DatabaseError): pass
class OperationalError(DatabaseError): pass
class ProgrammingError(DatabaseError): pass
class NotSupportedError(DatabaseError): pass


class Row:
    """Small sqlite3.Row-compatible object used by cve-bin-tool."""
    def __init__(self, columns: list[str], values: tuple[Any, ...]):
        self._columns = list(columns)
        self._values = tuple(values)
        self._index = {name.lower(): i for i, name in enumerate(self._columns)}

    def __getitem__(self, key):
        if isinstance(key, int) or isinstance(key, slice):
            return self._values[key]
        return self._values[self._index[str(key).lower()]]

    def __iter__(self) -> Iterator[Any]:
        # sqlite3.Row iterates over values, not column names.
        # keys() retains the mapping protocol used by dict(row).
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def keys(self):
        return list(self._columns)

    def __repr__(self):
        return f"Row({dict(self)!r})"


def _load_pyodbc():
    try:
        import pyodbc
        return pyodbc
    except ImportError as exc:
        raise OperationalError("pyodbc is required for the MSSQL backend") from exc


def _map_error(exc: Exception) -> Error:
    name = exc.__class__.__name__.lower()
    msg = str(exc)
    if "integrity" in name or any(code in msg for code in ("23000", "2627", "2601", "547")):
        return IntegrityError(msg)
    if "programming" in name or "42000" in msg:
        return ProgrammingError(msg)
    return OperationalError(msg)


class Cursor:
    def __init__(self, connection: "Connection", raw_cursor):
        self.connection = connection
        self._raw = raw_cursor
        self.row_factory: Callable[[Any, Any], Any] | None = None
        self._mode: str | None = None
        self._restore_unknown_score = False

    @property
    def description(self):
        return self._raw.description

    @property
    def rowcount(self):
        return self._raw.rowcount

    @property
    def lastrowid(self):
        return None

    def _params_for_mode(self, parameters):
        if self._mode and self._mode.startswith("pragma_table_info:"):
            table = self._mode.split(":", 1)[1]
            return (table,)
        return tuple(parameters) if parameters is not None else ()

    def execute(self, sql: str, parameters=()):
        translated, mode = translate(sql)
        self._mode = mode
        params = self._params_for_mode(parameters)
        # SQLite compares its TEXT 'unknown' score above a numeric threshold.
        # The SQL Server migration stores that sentinel as NULL in a FLOAT column.
        # Restore unscored findings only for the scanner's zero-minimum query.
        self._restore_unknown_score = False
        if (re.search(r"\bFROM\s+(?:dbo\.)?cve_severity\b", sql, re.I)
                and re.search(r"\bscore\s*>=\s*\?", sql, re.I)
                and re.search(r"\bdescription\s*!=\s*[\"']unknown[\"']", sql, re.I)
                and params and isinstance(params[-1], (int, float))
                and not isinstance(params[-1], bool) and params[-1] == 0):
            translated, count = re.subn(
                r"\bscore\s*>=\s*\?",
                "(score >= ? OR score IS NULL)", translated, count=1, flags=re.I,
            )
            self._restore_unknown_score = bool(count)
        try:
            self._raw.execute(translated, params)
        except Exception as exc:
            raise _map_error(exc) from exc
        return self

    def executemany(self, sql: str, seq_of_parameters):
        translated, mode = translate(sql)
        if mode:
            raise NotSupportedError(f"executemany is not supported for translated mode {mode}")
        try:
            if hasattr(self._raw, "fast_executemany"):
                self._raw.fast_executemany = True
            self._raw.executemany(translated, seq_of_parameters)
        except Exception as exc:
            raise _map_error(exc) from exc
        return self

    def _columns(self) -> list[str]:
        # SQL Server may return the source spelling "CVE_number" even when
        # SQLite would expose the lowercase column name expected by CVE(**row).
        # Normalize this identifier at the result boundary, leaving SQL and
        # all other mixed-case identifiers (e.g. versionStartIncluding) alone.
        return ["cve_number" if d[0].lower() == "cve_number" else d[0]
                for d in (self.description or [])]

    def _convert(self, raw_row):
        if raw_row is None:
            return None
        values = list(raw_row)
        # SQL Server stores cve_metrics' heterogeneous metric columns as text
        # so it can losslessly represent SQLite's literal "unknown" sentinel.
        # Restore SQLite-like Python numeric values for ordinary metric rows.
        for i, name in enumerate(self._columns()):
            value = values[i]
            if value is None or not isinstance(value, str) or value.lower() == "unknown":
                continue
            if name.lower() == "metric_id":
                try:
                    values[i] = int(value)
                except ValueError:
                    pass
            elif name.lower() == "metric_score":
                try:
                    values[i] = float(value)
                except ValueError:
                    pass
        if self._restore_unknown_score:
            for i, name in enumerate(self._columns()):
                if name.lower() == "score" and values[i] is None:
                    values[i] = "unknown"
        values = tuple(values)
        factory = self.row_factory if self.row_factory is not None else self.connection.row_factory
        if factory is None:
            return values
        if factory is Row:
            return Row(self._columns(), values)
        # sqlite3 row_factory signature is (cursor, tuple_row)
        return factory(self, values)

    def fetchone(self):
        return self._convert(self._raw.fetchone())

    def fetchmany(self, size=None):
        rows = self._raw.fetchmany(size) if size is not None else self._raw.fetchmany()
        return [self._convert(r) for r in rows]

    def fetchall(self):
        return [self._convert(r) for r in self._raw.fetchall()]

    def close(self):
        return self._raw.close()

    def __iter__(self):
        return self

    def __next__(self):
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row


class Connection:
    def __init__(self, raw_connection):
        self._raw = raw_connection
        self.row_factory: Callable[[Any, Any], Any] | None = None

    def cursor(self):
        return Cursor(self, self._raw.cursor())

    def execute(self, sql, parameters=()):
        return self.cursor().execute(sql, parameters)

    def executemany(self, sql, seq_of_parameters):
        return self.cursor().executemany(sql, seq_of_parameters)

    def commit(self):
        try:
            return self._raw.commit()
        except Exception as exc:
            raise _map_error(exc) from exc

    def rollback(self):
        try:
            return self._raw.rollback()
        except Exception as exc:
            raise _map_error(exc) from exc

    def close(self):
        return self._raw.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        return False


def connect(database=None, timeout=5.0, **kwargs) -> Connection:
    """sqlite3.connect-compatible entry point backed *only* by SQL Server.

    Every SQLite filename is treated as a logical database identifier. By
    default ``cve.db`` maps to SQL Server database ``cvedb`` and
    ``version_map.db`` maps to ``version_map``. Additional filenames can be mapped
    with CVE_MSSQL_DATABASE_MAP. There is no SQLite fallback.
    """
    pyodbc = _load_pyodbc()
    base_conn_str = os.environ.get("CVE_MSSQL_CONNECTION_STRING")
    try:
        target_db = sql_server_database_for(database)
        if base_conn_str:
            conn_str = with_database(base_conn_str, target_db)
        else:
            conn_str = file_connection_string(target_db)
    except CredentialError as exc:
        raise OperationalError(str(exc)) from None
    except Exception as exc:
        raise _map_error(exc) from exc
    try:
        raw = pyodbc.connect(conn_str, timeout=int(timeout), autocommit=False)
    except Exception:
        # Driver diagnostics may contain credentials; never expose them here.
        raise OperationalError("SQL Server connection failed; check login, network and TLS settings") from None
    conn = Connection(raw)
    conn.sqlite_database = logical_database_name(database)
    conn.sql_server_database = target_db
    return conn

