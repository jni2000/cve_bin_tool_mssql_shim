from cve_mssql_compat.dbapi import Connection, Row

SQL = '''SELECT CVE_number, severity, description, score, cvss_version, cvss_vector, data_source
FROM cve_severity WHERE CVE_number IN (?) AND score >= ? and description != "unknown"
ORDER BY CVE_number, last_modified DESC'''

class Raw:
    description = [(name,) for name in ("CVE_number", "severity", "description", "score", "cvss_version", "cvss_vector", "data_source")]
    rowcount = 1
    def __init__(self):
        self.sql = None
        self.params = None
    def execute(self, sql, params):
        self.sql, self.params = sql, params
    def fetchone(self):
        return ("GHSA-g98v-hv3f-hcfr", "UNKNOWN", "valid description", None, None, None, "OSV")

def test_zero_threshold_includes_null_and_restores_unknown():
    raw = Raw()
    conn = Connection(None)
    conn.row_factory = Row
    cursor = __import__("cve_mssql_compat.dbapi", fromlist=["Cursor"]).Cursor(conn, raw)
    cursor.execute(SQL, ["GHSA-g98v-hv3f-hcfr", 0])
    assert "(score >= ? OR score IS NULL)" in raw.sql
    assert raw.params == ("GHSA-g98v-hv3f-hcfr", 0)
    row = cursor.fetchone()
    assert dict(row)["score"] == "unknown"
    assert tuple(row)[3] == "unknown"

def test_positive_threshold_keeps_numeric_filter_and_null():
    raw = Raw()
    cursor = __import__("cve_mssql_compat.dbapi", fromlist=["Cursor"]).Cursor(Connection(None), raw)
    cursor.execute(SQL, ["GHSA-g98v-hv3f-hcfr", 1])
    assert "score >= ?" in raw.sql
    assert "score IS NULL" not in raw.sql
    assert cursor.fetchone()[3] is None

def test_unrelated_query_not_rewritten():
    raw = Raw()
    cursor = __import__("cve_mssql_compat.dbapi", fromlist=["Cursor"]).Cursor(Connection(None), raw)
    cursor.execute("SELECT score FROM cve_severity WHERE score >= ?", [0])
    assert "score IS NULL" not in raw.sql
    assert cursor._restore_unknown_score is False
