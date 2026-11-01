from __future__ import annotations

import re

_CREATE_TABLE_RE = re.compile(
    r"^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([\w\[\]]+)\s*\((.*)\)\s*;?\s*$",
    re.I | re.S,
)
_CREATE_INDEX_RE = re.compile(
    r"^\s*CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+([\w\[\]]+)\s+ON\s+([\w\[\]]+)\s*(\(.*\))\s*;?\s*$",
    re.I | re.S,
)
_PRAGMA_TABLE_INFO_RE = re.compile(r"^\s*PRAGMA\s+table_info\(([^)]+)\)\s*;?\s*$", re.I)
_SQLITE_MASTER_TABLES_RE = re.compile(
    r"^\s*SELECT\s+name\s+FROM\s+sqlite_master\s+WHERE\s+type\s*=\s*['\"]table['\"](?:\s+AND\s+name\s*=\s*\?)?\s*;?\s*$",
    re.I,
)
_INSERT_REPLACE_RE = re.compile(
    r"^\s*INSERT\s+or\s+REPLACE\s+INTO\s+([\w\[\]]+)\s*\((.*?)\)\s*VALUES\s*\((.*?)\)\s*;?\s*$",
    re.I | re.S,
)
_INSERT_CONFLICT_NOTHING_RE = re.compile(
    r"^\s*INSERT\s+INTO\s+([\w\[\]]+)\s*\((.*?)\)\s*VALUES\s*\((.*?)\)\s*ON\s+CONFLICT\s+DO\s+NOTHING\s*;?\s*$",
    re.I | re.S,
)

# Keys match the sodiacs branch schemas. cve_range has no uniqueness constraint,
# so SQLite's INSERT OR REPLACE is effectively a normal insert there.
REPLACE_KEYS = {
    "cve_severity": ["cve_number", "data_source"],
    "cve_exploited": ["cve_number"],
    "metrics": ["metrics_id"],
    "mismatch": ["purl", "vendor"],
    "purl2cpe": ["purl", "cpe"],
}


def _strip_identifier_quotes(name: str) -> str:
    return name.strip().strip("'\"[]")


def _split_csv(text: str) -> list[str]:
    # Sufficient for the static cve-bin-tool column lists: no nested commas.
    return [p.strip() for p in text.split(",") if p.strip()]


def _normalize_double_quoted_string_literals(sql: str) -> str:
    # Current scanner uses description != "unknown". SQL Server can treat
    # double quotes as identifiers under QUOTED_IDENTIFIER, so normalize this
    # one SQLite-style string literal form safely.
    return re.sub(r'(?i)(!=|=)\s*"([^"\r\n]*)"', lambda m: f"{m.group(1)} '{m.group(2).replace(chr(39), chr(39)*2)}'", sql)



def _translate_cve_metrics_query(sql: str) -> str:
    """Bridge cve_metrics' real SQLite behavior to SQL Server.

    The observed source DB contains many duplicate (cve_number, metric_id) rows,
    including differing historical payloads. SQL Server therefore stores a
    hidden row_id identity and no uniqueness constraint on the SQLite columns.
    For the scanner's loose SQLite GROUP BY query, return the earliest stored
    row per metric_id, which gives one representative row without SQL Server's
    invalid loose GROUP BY.
    """
    if not re.search(r"\bcve_metrics\b", sql, re.I):
        return sql

    # Exact scanner metric() shape from the sodiacs branch.
    if (re.search(r"SELECT\s+metrics\.metrics_name\s*,\s*cve_metrics\.metric_score\s*,\s*cve_metrics\.metric_field", sql, re.I | re.S)
            and re.search(r"cve_metrics\.cve_number\s*=\s*\?", sql, re.I)
            and re.search(r"GROUP\s+BY\s+cve_metrics\.metric_id", sql, re.I)):
        return (
            "WITH cm AS ("
            "SELECT metric_id, metric_score, metric_field, "
            "ROW_NUMBER() OVER (PARTITION BY metric_id ORDER BY row_id) AS rn "
            "FROM cve_metrics WHERE cve_number = ?"
            ") "
            "SELECT metrics.metrics_name, cm.metric_score, cm.metric_field "
            "FROM cm JOIN metrics ON cm.metric_id = CONVERT(NVARCHAR(32), metrics.metrics_id) "
            "WHERE cm.rn = 1"
        )

    sql = re.sub(
        r"cve_metrics\.metric_id\s*=\s*metrics\.metrics_id",
        "cve_metrics.metric_id = CONVERT(NVARCHAR(32), metrics.metrics_id)",
        sql, flags=re.I,
    )
    sql = re.sub(
        r"metrics\.metrics_id\s*=\s*cve_metrics\.metric_id",
        "CONVERT(NVARCHAR(32), metrics.metrics_id) = cve_metrics.metric_id",
        sql, flags=re.I,
    )
    # Hide SQL-Server-only row_id from SQLite-facing SELECT * calls.
    sql = re.sub(
        r"(?i)SELECT\s+\*\s+FROM\s+(?:\[?cve_metrics\]?|'cve_metrics')",
        "SELECT cve_number, metric_id, metric_score, metric_field FROM cve_metrics",
        sql,
    )
    return sql

def translate(sql: str) -> tuple[str, str | None]:
    """Return (T-SQL, mode).

    mode is used by the cursor for result-shape emulation (currently
    ``pragma_table_info`` only).
    """
    original = sql
    sql = sql.strip()

    m = _PRAGMA_TABLE_INFO_RE.match(sql)
    if m:
        table = _strip_identifier_quotes(m.group(1))
        # Shape compatible with PRAGMA table_info: cid, name, type, notnull, dflt_value, pk
        return (
            """
            SELECT
                CAST(c.column_id - 1 AS int) AS cid,
                c.name,
                TYPE_NAME(c.user_type_id) AS type,
                CAST(CASE WHEN c.is_nullable = 0 THEN 1 ELSE 0 END AS int) AS notnull,
                dc.definition AS dflt_value,
                CAST(CASE WHEN ic.column_id IS NULL THEN 0 ELSE 1 END AS int) AS pk
            FROM sys.columns c
            JOIN sys.tables t ON t.object_id = c.object_id
            LEFT JOIN sys.default_constraints dc ON dc.object_id = c.default_object_id
            LEFT JOIN (
                SELECT ic.object_id, ic.column_id
                FROM sys.indexes i
                JOIN sys.index_columns ic
                  ON ic.object_id=i.object_id AND ic.index_id=i.index_id
                WHERE i.is_primary_key=1
            ) ic ON ic.object_id=c.object_id AND ic.column_id=c.column_id
            WHERE t.name = ?
            ORDER BY c.column_id
            """.strip(),
            f"pragma_table_info:{table}",
        )

    m = _SQLITE_MASTER_TABLES_RE.match(sql)
    if m:
        has_name_param = bool(re.search(r"\bname\s*=\s*\?", sql, re.I))
        q = "SELECT name FROM sys.tables"
        if has_name_param:
            q += " WHERE name = ?"
        q += " ORDER BY name"
        return q, None

    m = _CREATE_TABLE_RE.match(sql)
    if m:
        table, body = m.groups()
        table_clean = _strip_identifier_quotes(table)
        if table_clean.lower() == "cve_metrics":
            return (
                "IF OBJECT_ID(N'dbo.cve_metrics', N'U') IS NULL BEGIN "
                "CREATE TABLE cve_metrics ("
                "row_id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY, "
                "cve_number NVARCHAR(128) NOT NULL, "
                "metric_id NVARCHAR(32) NOT NULL, "
                "metric_score NVARCHAR(128) NULL, "
                "metric_field NVARCHAR(2048) NULL) END",
                None,
            )
        body = re.sub(r"\bTEXT\b", "NVARCHAR(MAX)", body, flags=re.I)
        body = re.sub(r"\bREAL\b", "FLOAT", body, flags=re.I)
        body = re.sub(r"\bBLOB\b", "VARBINARY(MAX)", body, flags=re.I)
        # Keep INTEGER and TIMESTAMP; both are accepted by SQL Server (TIMESTAMP
        # is rowversion in SQL Server, however cve-bin-tool stores datetimes).
        # Map TIMESTAMP explicitly to DATETIME2 for semantic compatibility.
        body = re.sub(r"\bTIMESTAMP\b", "DATETIME2", body, flags=re.I)
        return (
            f"IF OBJECT_ID(N'dbo.{table_clean}', N'U') IS NULL BEGIN CREATE TABLE {table_clean} ({body}) END",
            None,
        )

    m = _CREATE_INDEX_RE.match(sql)
    if m:
        index, table, columns = m.groups()
        index_clean = _strip_identifier_quotes(index)
        table_clean = _strip_identifier_quotes(table)
        return (
            f"IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'{index_clean}' "
            f"AND object_id=OBJECT_ID(N'dbo.{table_clean}')) "
            f"CREATE INDEX {index_clean} ON {table_clean} {columns}",
            None,
        )

    m = _INSERT_REPLACE_RE.match(sql)
    if m:
        table, cols_text, vals_text = m.groups()
        table_clean = _strip_identifier_quotes(table)
        cols = [_strip_identifier_quotes(c) for c in _split_csv(cols_text)]
        vals = _split_csv(vals_text)
        keys = REPLACE_KEYS.get(table_clean.lower())
        if not keys:
            return f"INSERT INTO {table_clean} ({', '.join(cols)}) VALUES ({', '.join(vals)})", None
        # Parameter order stays identical to the SQLite INSERT. SQL Server
        # receives one VALUES row and applies UPDATE/INSERT based on key columns.
        src_cols = ", ".join(cols)
        on = " AND ".join(f"target.{k}=source.{k}" for k in keys)
        non_keys = [c for c in cols if c.lower() not in {k.lower() for k in keys}]
        update = ", ".join(f"target.{c}=source.{c}" for c in non_keys)
        insert_cols = ", ".join(cols)
        insert_vals = ", ".join(f"source.{c}" for c in cols)
        matched = f"WHEN MATCHED THEN UPDATE SET {update} " if update else ""
        return (
            f"MERGE INTO {table_clean} AS target "
            f"USING (VALUES ({', '.join(vals)})) AS source ({src_cols}) "
            f"ON {on} {matched}"
            f"WHEN NOT MATCHED THEN INSERT ({insert_cols}) VALUES ({insert_vals});",
            None,
        )

    m = _INSERT_CONFLICT_NOTHING_RE.match(sql)
    if m:
        table, cols_text, vals_text = m.groups()
        table_clean = _strip_identifier_quotes(table)
        cols = [_strip_identifier_quotes(c) for c in _split_csv(cols_text)]
        vals = _split_csv(vals_text)
        keys = REPLACE_KEYS.get(table_clean.lower(), cols)
        on = " AND ".join(f"target.{k}=source.{k}" for k in keys)
        return (
            f"MERGE INTO {table_clean} AS target "
            f"USING (VALUES ({', '.join(vals)})) AS source ({', '.join(cols)}) "
            f"ON {on} "
            f"WHEN NOT MATCHED THEN INSERT ({', '.join(cols)}) VALUES ({', '.join('source.' + c for c in cols)});",
            None,
        )

    # SQLite allows SELECT * FROM 'table'. SQL Server interprets quoted strings
    # differently, so convert this exact branch pattern to an identifier.
    sql = re.sub(r"(?i)\bFROM\s+'([A-Za-z_][A-Za-z0-9_]*)'", r"FROM [\1]", sql)
    sql = _normalize_double_quoted_string_literals(sql)
    sql = _translate_cve_metrics_query(sql)
    return sql, None
