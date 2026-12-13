# cve-bin-tool MSSQL sqlite3 compatibility shim v0.3.8

Runtime shim for the `jni2000/cve-bin-tool` `sodiacs` deployment where production scanners use Microsoft SQL Server instead of SQLite.

## Routing

Every intercepted `sqlite3.connect()` goes to SQL Server. The SQLite filename is treated only as a logical routing key:

- `cve.db` → SQL Server database `cvedb`
- `version_map.db` → SQL Server database `version_map`
- any other `*.db` → `cvebt_<sanitized_name>` unless overridden

The production architecture does **not** require a separate SQL Server copy of downloaded `purl2cpe.db`; its mappings are already in `cvedb.dbo.purl2cpe` after the completed `cve.db` is migrated.

## Configuration

```bash
export CVE_MSSQL_CONNECTION_STRING='DRIVER={ODBC Driver 18 for SQL Server};SERVER=sqlhost;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes'
```

Optional mapping override:

```bash
export CVE_MSSQL_DATABASE_MAP='{"cve.db":"cvedb","version_map.db":"version_map"}'
```

Run:

```bash
cve-bin-tool-mssql --help
cve-bin-tool-mssql /path/to/scan
```

The launcher creates empty sentinel files for `cve.db` and `version_map.db` only for cve-bin-tool filesystem existence/mtime checks. They are not SQLite databases.

This is a targeted compatibility layer, not a universal SQLite implementation. It translates the SQLite API/SQL surface observed in the target cve-bin-tool branch.

## v0.3.1

Version synchronized with migration utility v0.3.1. Runtime routing/translation behavior is unchanged from v0.3; this maintenance release accompanies the migration-side ODBC binding fix.


## v0.3.3 metric compatibility

The shim translates the cve-bin-tool metric join so SQL Server compares the migrated text `cve_metrics.metric_id` safely with `metrics.metrics_id`, removes the branch's SQLite-only loose `GROUP BY`, and converts numeric metric ID/score strings back to SQLite-like Python `int`/`float` values on fetch while leaving the literal `unknown` sentinel unchanged.


## v0.3.3 cve_metrics compatibility
Preserves duplicate cve_metrics rows with a SQL-Server-only row_id identity. The SQLite-facing compatibility layer hides row_id and emulates the scanner loose GROUP BY by choosing the earliest stored row per metric_id.

## v0.3.4 row compatibility

`Row` iterates over values like `sqlite3.Row`, while preserving `keys()`, indexed/name-based access, and `dict(row)`. This fixes positional unpacking of wildcard CVE range records in `CVEScanner.get_cves()`. No SQL Server schema changes required.

## v0.3.6 CVE column compatibility

Normalize SQL Server `CVE_number` result metadata to `cve_number` so `CVE(**dict(row))` works. Other mixed-case columns are unchanged.

## v0.3.6 unscored CVEs

For the scanner severity SELECT at minimum score 0, include SQL Server NULL scores and restore the SQLite `unknown` sentinel in result rows. Positive thresholds remain unchanged. No database migration is required.

## v0.3.7 protected credentials (Linux)

A nonempty CVE_MSSQL_CONNECTION_STRING still takes precedence and uses the original routing logic. Otherwise the shim reads ~/.config/cve-bin-tool/mssql.conf and its separate password file. No environment variable is created. Both files must be regular files owned by the effective user, mode 0600, not symbolic links; the configuration directory must be owned by that user, mode 0700. Keep parent directories trusted. Relative password_file paths are resolved against the configuration directory.

```ini
[sqlserver]
server = 192.168.0.94,1433
username = cve_runtime
driver = ODBC Driver 18 for SQL Server
encrypt = yes
trust_server_certificate = no
password_file = mssql.password
```

Database selection remains controlled by the existing database map, not the credential file. Set trust_server_certificate=yes only if necessary for an existing self-signed deployment; it disables server certificate verification. Connection errors are deliberately sanitized. Password files are plaintext, not protection against root or same-user malware. Use a dedicated least-privilege SQL login. Do not store credentials in the package or source control.

## v0.3.8 trusted credential owner for root (Linux)

Root may explicitly set `CVE_MSSQL_CREDENTIAL_UID` to the numeric UID of a trusted credential owner (for example, `1000`). The directory and both credential files must all belong to that UID. Existing mode and file-type checks remain unchanged. If unset, root must use root-owned credentials as before. Non-root processes ignore this setting and must use their own credentials. Invalid UID values are rejected when running as root.

For rootful EMBA Docker without UID remapping, bind mount the host user's credential directory read-only at `/root/.config/cve-bin-tool` and set `CVE_MSSQL_CREDENTIAL_UID` to the host user's numeric UID. Keep the host directory mode 0700 and files mode 0600. Do not use an untrusted UID or mount source; the selected owner can change credentials on the host. The legacy connection string still takes precedence.

