from cve_mssql_compat.translator import translate


def test_create_table_if_not_exists():
    q, mode = translate("CREATE TABLE IF NOT EXISTS metrics (metrics_id INTEGER, metrics_name TEXT, PRIMARY KEY(metrics_id))")
    assert "IF OBJECT_ID" in q
    assert "NVARCHAR(MAX)" in q
    assert mode is None


def test_create_index_if_not_exists():
    q, _ = translate("CREATE INDEX IF NOT EXISTS product_index ON cve_range (cve_number, vendor, product)")
    assert "sys.indexes" in q
    assert "CREATE INDEX product_index" in q


def test_sqlite_master():
    q, _ = translate("SELECT name FROM sqlite_master WHERE type='table' AND name=?")
    assert q == "SELECT name FROM sys.tables WHERE name = ? ORDER BY name"


def test_pragma_table_info():
    q, mode = translate("PRAGMA table_info(metrics)")
    assert "sys.columns" in q
    assert mode == "pragma_table_info:metrics"


def test_insert_replace_pk():
    q, _ = translate("INSERT or REPLACE INTO metrics (metrics_id, metrics_name) VALUES (?, ?)")
    assert q.startswith("MERGE INTO metrics")
    assert "target.metrics_id=source.metrics_id" in q


def test_insert_replace_range_is_plain_insert():
    q, _ = translate("INSERT or REPLACE INTO cve_range (cve_number, vendor, product) VALUES (?, ?, ?)")
    assert q.startswith("INSERT INTO cve_range")


def test_on_conflict_nothing():
    q, _ = translate("INSERT INTO purl2cpe (purl, cpe) VALUES (?, ?) ON CONFLICT DO NOTHING;")
    assert q.startswith("MERGE INTO purl2cpe")
    assert "WHEN NOT MATCHED" in q


def test_double_quote_unknown():
    q, _ = translate('SELECT * FROM cve_severity WHERE description != "unknown"')
    assert "description != 'unknown'" in q


def test_quoted_table():
    q, _ = translate("SELECT * FROM 'metrics'")
    assert q == "SELECT * FROM [metrics]"


def test_cve_metrics_join_and_loose_group_by():
    q, _ = translate("""
        SELECT metrics.metrics_name, cve_metrics.metric_score, cve_metrics.metric_field
        FROM cve_metrics, metrics
        WHERE cve_metrics.cve_number = ? AND cve_metrics.metric_id = metrics.metrics_id
        GROUP BY cve_metrics.metric_id;
    """)
    assert "ROW_NUMBER() OVER (PARTITION BY metric_id ORDER BY row_id)" in q
    assert "cm.metric_id = CONVERT(NVARCHAR(32), metrics.metrics_id)" in q
    assert "GROUP BY" not in q.upper()


def test_create_cve_metrics_preserves_mixed_sqlite_types():
    q, _ = translate("CREATE TABLE IF NOT EXISTS cve_metrics (cve_number TEXT, metric_id INTEGER, metric_score REAL, metric_field TEXT, PRIMARY KEY(cve_number, metric_id))")
    assert "row_id BIGINT IDENTITY(1,1)" in q
    assert "metric_id NVARCHAR(32)" in q
    assert "metric_score NVARCHAR(128)" in q
    assert "PRIMARY KEY(cve_number, metric_id)" not in q.replace(" ", "")


def test_cve_metrics_insert_replace_is_plain_insert():
    q, _ = translate("INSERT or REPLACE INTO cve_metrics (cve_number, metric_id, metric_score, metric_field) VALUES (?, ?, ?, ?)")
    assert q.startswith("INSERT INTO cve_metrics")
    assert "MERGE" not in q

def test_cve_metrics_select_star_hides_row_id():
    q, _ = translate("SELECT * FROM cve_metrics")
    assert q == "SELECT cve_number, metric_id, metric_score, metric_field FROM cve_metrics"
