"""Owner-only Linux credential files; no environment mutation."""
import configparser
import os
import stat
from pathlib import Path


class CredentialError(Exception):
    pass


def _credential_uid():
    uid = os.geteuid()
    if uid == 0:
        configured = os.environ.get('CVE_MSSQL_CREDENTIAL_UID')
        if configured is not None:
            if not configured.isascii() or not configured.isdecimal():
                raise CredentialError('Invalid CVE_MSSQL_CREDENTIAL_UID')
            try:
                uid = int(configured)
            except ValueError:
                raise CredentialError('Invalid CVE_MSSQL_CREDENTIAL_UID') from None
            if uid > 4294967294:
                raise CredentialError('Invalid CVE_MSSQL_CREDENTIAL_UID')
    return uid


def _read_private(path, owner_uid):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise CredentialError('Credential files must be regular, owned by the expected credential UID, and mode 0600')
            return stream.read(65537)
    except (OSError, UnicodeError):
        raise CredentialError('Cannot read protected MSSQL credential file') from None


def _odbc(value):
    if not value or any(c in value for c in '\x00\r\n'):
        raise CredentialError('Empty or invalid MSSQL connection setting')
    return '{' + value.replace('}', '}}') + '}'


def file_connection_string(database):
    owner_uid = _credential_uid()
    directory = Path.home() / '.config' / 'cve-bin-tool'
    try:
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise CredentialError('MSSQL configuration directory must be owner-only (0700)')
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(_read_private(directory / 'mssql.conf', owner_uid))
        settings = parser['sqlserver']
        password_path = Path(settings.get('password_file', 'mssql.password')).expanduser()
        if not password_path.is_absolute():
            password_path = directory / password_path
        password = _read_private(password_path, owner_uid).removesuffix('\n')
        if len(password) > 65536:
            raise CredentialError('MSSQL password file is too large')
        trust = settings.get('trust_server_certificate', 'no').lower()
        encrypt = settings.get('encrypt', 'yes').lower()
        if trust not in ('yes', 'no') or encrypt != 'yes':
            raise CredentialError('File credentials require encrypt=yes and trust_server_certificate=yes or no')
        fields = {'DRIVER': settings.get('driver', 'ODBC Driver 18 for SQL Server'),
                  'SERVER': settings['server'], 'DATABASE': database,
                  'UID': settings['username'], 'PWD': password,
                  'Encrypt': encrypt, 'TrustServerCertificate': trust}
        return ';'.join(key + '=' + _odbc(value) for key, value in fields.items()) + ';'
    except (OSError, ValueError, KeyError, configparser.Error):
        raise CredentialError('Invalid or missing MSSQL configuration; check mssql.conf and mssql.password') from None

