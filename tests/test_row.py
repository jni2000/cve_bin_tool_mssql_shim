"""sqlite3.Row semantics required by CVEScanner.get_cves."""
import sqlite3

from cve_mssql_compat.dbapi import Row


def test_row_matches_sqlite_for_positional_and_mapping_access():
    columns = ["CVE_number", "versionStartIncluding", "versionEndExcluding"]
    values = ("CVE-2020-25575", "1.0", "2.0")
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    original = conn.execute(
        'SELECT ? AS CVE_number, ? AS versionStartIncluding, ? AS versionEndExcluding',
        values,
    ).fetchone()
    candidate = Row(columns, values)
    assert tuple(candidate) == tuple(original) == values
    assert dict(candidate) == dict(original)
    assert candidate[0] == original[0]
    assert candidate["cve_NUMBER"] == original["cve_NUMBER"]
    assert candidate.keys() == original.keys()
    assert candidate[1:] == original[1:]
    conn.close()


def test_wildcard_range_unpacking_and_severity_dict():
    row = Row(
        ["CVE_number", "versionStartIncluding", "versionStartExcluding",
         "versionEndIncluding", "versionEndExcluding"],
        ("CVE-2020-25575", "", "", "", ""),
    )
    cve, start_inc, start_exc, end_inc, end_exc = row
    assert cve == "CVE-2020-25575"
    assert (start_inc, start_exc, end_inc, end_exc) == ("", "", "", "")
    severity = Row(["CVE_number", "severity", "score"], (cve, "HIGH", 7.5))
    assert dict(severity) == {"CVE_number": cve, "severity": "HIGH", "score": 7.5}


class _FakeRawCursor:
    description = [("CVE_number",), ("severity",), ("description",),
                   ("score",), ("cvss_version",), ("cvss_vector",),
                   ("data_source",)]
    rowcount = 1

    def fetchone(self):
        return ("CVE-2020-25575", "HIGH", "test description", 7.5, 3,
                "CVSS:3.1/test", "NVD")


def test_cursor_normalizes_cve_number_for_keyword_construction():
    from cve_mssql_compat.dbapi import Connection, Cursor
    conn = Connection(None)
    conn.row_factory = Row
    cursor = Cursor(conn, _FakeRawCursor())
    row = cursor.fetchone()
    assert row["CVE_number"] == "CVE-2020-25575"
    assert row["cve_number"] == "CVE-2020-25575"
    assert row.keys()[0] == "cve_number"
    assert tuple(row)[0] == "CVE-2020-25575"
    assert dict(row) == {
        "cve_number": "CVE-2020-25575", "severity": "HIGH",
        "description": "test description", "score": 7.5,
        "cvss_version": 3, "cvss_vector": "CVSS:3.1/test",
        "data_source": "NVD",
    }


def test_other_mixed_case_column_names_remain_unchanged():
    from cve_mssql_compat.dbapi import Connection, Cursor
    raw = _FakeRawCursor()
    raw.description = [("CVE_number",), ("versionStartIncluding",)]
    cursor = Cursor(Connection(None), raw)
    assert cursor._columns() == ["cve_number", "versionStartIncluding"]
