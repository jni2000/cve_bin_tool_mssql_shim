from __future__ import annotations

import json
import os
import re
from pathlib import Path


def logical_database_name(database) -> str:
    """Return the SQLite filename used by the caller (e.g. cve.db)."""
    if database is None:
        return "cve.db"
    return Path(str(database)).name


def database_map() -> dict[str, str]:
    """Map SQLite filenames to SQL Server database names.

    Example:
      CVE_MSSQL_DATABASE_MAP='{"cve.db":"cvedb","version_map.db":"version_map"}'
    """
    raw = os.environ.get("CVE_MSSQL_DATABASE_MAP", "").strip()
    if not raw:
        return {"cve.db": "cvedb", "version_map.db": "version_map"}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("CVE_MSSQL_DATABASE_MAP must be valid JSON") from exc
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError("CVE_MSSQL_DATABASE_MAP must be a JSON object of string:string entries")
    return value


def sql_server_database_for(database) -> str:
    logical = logical_database_name(database)
    mapping = database_map()
    # Unknown SQLite filenames still go to SQL Server. Give each one a
    # deterministic database name unless explicitly mapped.
    if logical in mapping:
        return mapping[logical]
    stem = Path(logical).stem
    safe = re.sub(r"[^A-Za-z0-9_]", "_", stem).strip("_") or "sqlite_compat"
    prefix = os.environ.get("CVE_MSSQL_DATABASE_PREFIX", "cvebt_")
    return f"{prefix}{safe}"


def with_database(conn_str: str, database_name: str) -> str:
    """Replace/add DATABASE (or Initial Catalog) in an ODBC connection string."""
    # SQL Server database names cannot be parameterized in the connection
    # string, so validate to a conservative identifier set.
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", database_name):
        raise ValueError(f"Unsafe SQL Server database name: {database_name!r}")

    parts = [p for p in conn_str.split(";") if p.strip()]
    out: list[str] = []
    replaced = False
    for part in parts:
        if "=" not in part:
            out.append(part)
            continue
        key, value = part.split("=", 1)
        if key.strip().lower() in {"database", "initial catalog"}:
            if not replaced:
                out.append(f"DATABASE={database_name}")
                replaced = True
        else:
            out.append(part)
    if not replaced:
        out.append(f"DATABASE={database_name}")
    return ";".join(out) + ";"
