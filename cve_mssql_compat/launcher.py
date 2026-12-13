"""Run cve-bin-tool with global sqlite3 -> SQL Server interception."""
from __future__ import annotations

import sys
import types
from pathlib import Path
from importlib.metadata import version


def _install_sqlite_proxy():
    # Import stdlib sqlite3 only so constants/adapters/exceptions that callers
    # may import remain visible. connect() itself is replaced globally and
    # never opens a SQLite file.
    import sqlite3 as stdlib_sqlite3
    from . import dbapi as mssql

    proxy = types.ModuleType("sqlite3")
    for name in dir(stdlib_sqlite3):
        setattr(proxy, name, getattr(stdlib_sqlite3, name))

    proxy.connect = mssql.connect
    proxy.Connection = mssql.Connection
    proxy.Cursor = mssql.Cursor
    proxy.Row = mssql.Row
    proxy.Error = mssql.Error
    proxy.DatabaseError = mssql.DatabaseError
    proxy.IntegrityError = mssql.IntegrityError
    proxy.OperationalError = mssql.OperationalError
    proxy.ProgrammingError = mssql.ProgrammingError
    proxy.NotSupportedError = mssql.NotSupportedError
    sys.modules["sqlite3"] = proxy


def _ensure_sentinels():
    """Keep filesystem-only existence/freshness checks from triggering updates.

    These are marker files only; sqlite3.connect() never reads them.
    """
    from cve_bin_tool.database_defaults import DBNAME, DISK_LOCATION_DEFAULT

    paths = [Path(DISK_LOCATION_DEFAULT) / DBNAME]
    # cvedb.populate_purl2cpe() checks this path before calling connect().
    paths.append(Path(DISK_LOCATION_DEFAULT) / "purl2cpe" / "purl2cpe.db")
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text("MSSQL_PROXY\n", encoding="utf-8")
    return paths


def main():
    from .version import __version__

    if "--shim-version" in sys.argv[1:]:
        print(f"cve-bin-tool-mssql compatibility shim v{version('cve-mssql-compat')}")
        return 0

    _install_sqlite_proxy()
    _ensure_sentinels()
    from cve_bin_tool.cli import main as cve_main
    return cve_main(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
