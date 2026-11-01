import json

from cve_mssql_compat.routing import (
    logical_database_name,
    sql_server_database_for,
    with_database,
)


def test_default_database_mapping(monkeypatch):
    monkeypatch.delenv("CVE_MSSQL_DATABASE_MAP", raising=False)
    assert sql_server_database_for("/tmp/cve.db") == "cvedb"
    assert sql_server_database_for("/tmp/version_map/version_map.db") == "version_map"


def test_unknown_database_still_routes_to_mssql(monkeypatch):
    monkeypatch.delenv("CVE_MSSQL_DATABASE_MAP", raising=False)
    monkeypatch.delenv("CVE_MSSQL_DATABASE_PREFIX", raising=False)
    assert sql_server_database_for("/tmp/foo-cache.db") == "cvebt_foo_cache"


def test_custom_map(monkeypatch):
    monkeypatch.setenv("CVE_MSSQL_DATABASE_MAP", json.dumps({"cve.db": "SecurityCVE", "other.db": "OtherDB"}))
    assert sql_server_database_for("/x/cve.db") == "SecurityCVE"
    assert sql_server_database_for("other.db") == "OtherDB"


def test_replace_database_connection_string():
    value = with_database("DRIVER={ODBC Driver 18 for SQL Server};SERVER=x;DATABASE=old;Encrypt=yes;", "newdb")
    assert "DATABASE=newdb;" in value
    assert "DATABASE=old;" not in value


def test_add_database_connection_string():
    value = with_database("DRIVER={ODBC Driver 18 for SQL Server};SERVER=x;", "newdb")
    assert value.endswith("DATABASE=newdb;")


def test_logical_name():
    assert logical_database_name("/a/b/version_map.db") == "version_map.db"
