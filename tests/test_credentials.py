import os
import pytest
from cve_mssql_compat import dbapi
from cve_mssql_compat.credentials import file_connection_string, CredentialError

@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.delenv('CVE_MSSQL_CONNECTION_STRING', raising=False)
    monkeypatch.delenv('CVE_MSSQL_CREDENTIAL_UID', raising=False)
    monkeypatch.delenv('CVE_MSSQL_DATABASE_MAP', raising=False)
    d = tmp_path / '.config' / 'cve-bin-tool'
    d.mkdir(parents=True, mode=0o700)
    (d/'mssql.conf').write_text('[sqlserver]\nserver=host,1433\nusername=reader\n')
    (d/'mssql.password').write_text('a;DATABASE=bad} %\n')
    for p in d.iterdir(): p.chmod(0o600)
    return d

def test_file(config):
    s = file_connection_string('version_map')
    assert 'DATABASE={version_map}' in s
    assert 'PWD={a;DATABASE=bad}} %}' in s
    assert 'TrustServerCertificate={no}' in s
    assert 'CVE_MSSQL_CONNECTION_STRING' not in os.environ

@pytest.mark.parametrize('name', ['mssql.conf', 'mssql.password'])
def test_permissions(config, name):
    (config/name).chmod(0o644)
    with pytest.raises(CredentialError): file_connection_string('cvedb')

@pytest.mark.parametrize('name', ['mssql.conf', 'mssql.password'])
def test_symlink(config, name):
    p = config/name
    p.rename(config/'other')
    p.symlink_to(config/'other')
    with pytest.raises(CredentialError): file_connection_string('cvedb')

def test_connect(config, monkeypatch):
    class Driver:
        def connect(self, string, **kwargs):
            self.string = string
            return object()
    driver = Driver()
    monkeypatch.setattr(dbapi, '_load_pyodbc', lambda: driver)
    assert dbapi.connect('version_map.db').sql_server_database == 'version_map'
    assert 'DATABASE={version_map}' in driver.string
    monkeypatch.setenv('CVE_MSSQL_CONNECTION_STRING', 'SERVER=legacy;PWD=test')
    dbapi.connect('cve.db')
    assert driver.string == 'SERVER=legacy;PWD=test;DATABASE=cvedb;'

def test_redacted(config, monkeypatch):
    class Driver:
        def connect(self, string, **kwargs): raise RuntimeError(string)
    monkeypatch.setattr(dbapi, '_load_pyodbc', lambda: Driver())
    with pytest.raises(dbapi.OperationalError) as exc: dbapi.connect()
    assert 'PWD' not in str(exc.value)
    assert exc.value.__suppress_context__


@pytest.fixture
def delegated_config(config, monkeypatch):
    if os.geteuid() != 0:
        pytest.skip('Real ownership test requires root')
    for p in [config, *config.iterdir()]:
        os.chown(p, 12345, 12345)
    monkeypatch.setenv('CVE_MSSQL_CREDENTIAL_UID', '12345')
    return config


def test_root_delegated_owner(delegated_config):
    assert 'DATABASE={cvedb}' in file_connection_string('cvedb')


@pytest.mark.parametrize('name', ['.', 'mssql.conf', 'mssql.password'])
def test_root_wrong_owner(delegated_config, name):
    os.chown(delegated_config/name, 0, 0)
    with pytest.raises(CredentialError): file_connection_string('cvedb')


def test_root_requires_explicit_uid(delegated_config, monkeypatch):
    monkeypatch.delenv('CVE_MSSQL_CREDENTIAL_UID')
    with pytest.raises(CredentialError): file_connection_string('cvedb')


@pytest.mark.parametrize('name', ['.', 'mssql.conf', 'mssql.password'])
def test_delegated_permissions(delegated_config, name):
    (delegated_config/name).chmod(0o755 if name == '.' else 0o644)
    with pytest.raises(CredentialError): file_connection_string('cvedb')


@pytest.mark.parametrize('name', ['mssql.conf', 'mssql.password'])
def test_delegated_symlink(delegated_config, name):
    p = delegated_config/name
    p.rename(delegated_config/'other')
    p.symlink_to(delegated_config/'other')
    with pytest.raises(CredentialError): file_connection_string('cvedb')


@pytest.mark.parametrize('value', ['', '-1', 'abc', '1.5', ' 1000', '4294967295'])
def test_invalid_root_uid(config, monkeypatch, value):
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setenv('CVE_MSSQL_CREDENTIAL_UID', value)
    with pytest.raises(CredentialError): file_connection_string('cvedb')


def test_nonroot_ignores_override(config, monkeypatch):
    uid = os.geteuid()
    if uid == 0:
        uid = 12345
        for p in [config, *config.iterdir()]:
            os.chown(p, uid, uid)
    monkeypatch.setattr(os, 'geteuid', lambda: uid)
    monkeypatch.setenv('CVE_MSSQL_CREDENTIAL_UID', '0')
    assert 'DATABASE={cvedb}' in file_connection_string('cvedb')

