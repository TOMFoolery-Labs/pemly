"""
The `pemly` command installed by the Linux packages.

Runs as root under the bundled Python and uses only its standard library. Anything that
needs Pemly itself is run through manage.py as the unprivileged `pemly` user.
"""

import argparse
import base64
import getpass
import grp
import json
import os
import pwd
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

LIB = Path('/usr/lib/pemly')
PYTHON = LIB / 'bin' / 'pemly-python'
MANAGE = LIB / 'app' / 'manage.py'
ENV_FILE = Path('/etc/pemly/pemly.env')
CERT_DIR = Path('/etc/pemly/tls')
PROXY_SCRIPTS = Path('/usr/share/pemly/proxy')
PROXIES = ('nginx', 'apache', 'caddy')
USER = 'pemly'
DEFAULT_LISTEN = '127.0.0.1:8000'
# Over the local socket PostgreSQL identifies the connecting system user, so a local
# database needs no password at all.
LOCAL_DATABASE_URL = 'postgres://pemly@%2Frun%2Fpostgresql/pemly'
MIN_POSTGRES = 14  # what Django 5.2 supports

DOMAIN_PATTERN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*')

POSTGRES_HELP = {
    'debian': """    apt install postgresql""",
    'rhel': """    dnf module enable postgresql:16     # version 9 only; its default is too old
    dnf install postgresql-server
    postgresql-setup --initdb
    systemctl enable --now postgresql""",
    'arch': """    pacman -S postgresql
    runuser -u postgres -- initdb -D /var/lib/postgres/data
    systemctl enable --now postgresql""",
}


class Failure(Exception):
    pass


def info(message=''):
    print(message, flush=True)


def require_root():
    if os.geteuid() != 0:
        raise Failure('Run this as root (sudo).')


# -----------------------------------------------------------------------------
# Running things
# -----------------------------------------------------------------------------
def run_as(user, command, extra_env=None, **kwargs):
    """Run a command as another user, with none of root's environment."""
    account = pwd.getpwnam(user)
    env = {
        'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME': account.pw_dir,
        'LANG': os.environ.get('LANG', 'C.UTF-8'),
        'TERM': os.environ.get('TERM', 'dumb'),
        **(extra_env or {}),
    }
    return subprocess.run(
        [str(part) for part in command], env=env, cwd='/', text=True,
        user=account.pw_uid, group=account.pw_gid,
        # Keeps access to an HSM that is granted through a group.
        extra_groups=os.getgrouplist(user, account.pw_gid), **kwargs,
    )


def manage(*args, **kwargs):
    return run_as(USER, [PYTHON, MANAGE, *args], **kwargs)


def postgres(sql, database='postgres'):
    """Run SQL as the local PostgreSQL administrator; None if there is no server to ask."""
    try:
        result = run_as(
            'postgres', ['psql', '-X', '-v', 'ON_ERROR_STOP=1', '-d', database, '-tAc', sql],
            capture_output=True,
        )
    except (KeyError, FileNotFoundError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


# -----------------------------------------------------------------------------
# Configuration file
# -----------------------------------------------------------------------------
def valid_domain(value):
    value = value.strip().lower()
    if not DOMAIN_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(f"'{value}' is not a host name (example: pki.example.com)")
    return value


def valid_listen(value):
    host, _, port = value.rpartition(':')
    if not re.fullmatch(r'[0-9.]+|\[[0-9a-fA-F:]+\]', host) or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"'{value}' is not address:port (example: {DEFAULT_LISTEN})")
    return value


def quote_url(value):
    """Quote a URL for dotenv, which expands ${variables} even inside single quotes."""
    if '\n' in value or "'" in value or '\\' in value:
        raise Failure("The database URL may not contain quotes or backslashes; percent-encode them.")
    return "'" + value.replace('$', '%24') + "'"


def read_env():
    values = {}
    for line in ENV_FILE.read_text().splitlines():
        key, separator, value = line.partition('=')
        if separator and not line.lstrip().startswith('#'):
            values[key.strip()] = value.strip().strip('\'"')
    return values


def render_env(domain, listen, database_url):
    return f"""# Pemly configuration. After changing it: systemctl restart pemly
#
# BACK THIS FILE UP, separately from the database. ENCRYPTION_KEY decrypts every CA and
# certificate private key stored there, and it can never be regenerated.

PEMLY_DOMAIN={domain}
DJANGO_SECRET_KEY={secrets.token_urlsafe(48)}
ENCRYPTION_KEY={base64.urlsafe_b64encode(os.urandom(32)).decode()}
DATABASE_URL={quote_url(database_url)}

# Where Pemly listens for your reverse proxy. This is plain HTTP: if the proxy runs on
# another machine, firewall the port so that only the proxy can reach it.
PEMLY_LISTEN={listen}
#PEMLY_WORKERS=3

DJANGO_ALLOWED_HOSTS={domain},localhost,127.0.0.1
CSRF_TRUSTED_ORIGINS=https://{domain}

# Believe the proxy about HTTPS and the visitor's address. `pemly check` verifies that it
# sends both correctly.
USE_X_FORWARDED_PROTO=true
TRUST_X_FORWARDED_FOR=true

# Where `pemly issue-cert` writes tls.crt and tls.key.
PEMLY_CERT_DIR={CERT_DIR}

#DJANGO_LOG_LEVEL=INFO

# Certificates say their revocation list is at http://{domain}/ca/.../crl/. To publish it
# somewhere else, or to leave the address out with "none":
#PEMLY_CRL_BASE_URL=http://crl.example.com

# CA keys in an HSM or AWS KMS (optional):
#PEMLY_PKCS11_MODULE=/opt/hsm/libpkcs11.so
#PEMLY_PKCS11_TOKEN_LABEL=pemly
#PEMLY_PKCS11_PIN_FILE=/etc/pemly/hsm_pin
#PEMLY_AWS_KMS_REGION=us-east-1
"""


def write_env(content):
    # Never overwrites, and never exists with looser permissions, not even briefly.
    descriptor = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w') as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chown(ENV_FILE, 0, grp.getgrnam(USER).gr_gid)
    os.chmod(ENV_FILE, 0o640)


# -----------------------------------------------------------------------------
# setup
# -----------------------------------------------------------------------------
def distro_family():
    values = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        key, _, value = line.partition('=')
        values[key] = value.strip('"')
    names = {values.get('ID', ''), *values.get('ID_LIKE', '').split()}
    for family, members in {
        'debian': {'debian', 'ubuntu'}, 'rhel': {'rhel', 'fedora', 'centos'}, 'arch': {'arch'},
    }.items():
        if names & members:
            return family
    return None


def prepare_local_database():
    version = postgres('SHOW server_version_num')
    if not version:
        steps = POSTGRES_HELP.get(distro_family(), '    Install and start PostgreSQL 14 or newer')
        raise Failure(
            'No running PostgreSQL server was found on this machine. Set one up, then run this again:\n\n'
            f'{steps}\n\nOr use an existing server with --database-url.'
        )
    major = int(version) // 10000
    if major < MIN_POSTGRES:
        raise Failure(f'PostgreSQL {major} is too old; Pemly needs {MIN_POSTGRES} or newer.')

    if postgres("SELECT 1 FROM pg_roles WHERE rolname = 'pemly'") != '1':
        if postgres('CREATE ROLE pemly LOGIN') is None:
            raise Failure('Could not create the pemly database role.')
    if postgres("SELECT 1 FROM pg_database WHERE datname = 'pemly'") != '1':
        if postgres("CREATE DATABASE pemly OWNER pemly ENCODING 'UTF8' TEMPLATE template0") is None:
            raise Failure('Could not create the pemly database.')
    info(f'Using the local PostgreSQL {major} server.')


PROBE = """
import os, sys
import psycopg
try:
    with psycopg.connect(os.environ['DATABASE_URL'], connect_timeout=10) as connection:
        version = connection.info.server_version // 10000
        used = connection.execute("SELECT to_regclass('core_certificateauthority')").fetchone()[0]
        count = connection.execute('SELECT count(*) FROM core_certificateauthority').fetchone()[0] if used else 0
        print(version, count)
except psycopg.Error as exc:
    sys.exit(str(exc))
"""


def probe_database(database_url):
    """Return how many CAs the database already holds."""
    result = run_as(
        USER, [PYTHON, '-c', PROBE], {'DATABASE_URL': database_url}, capture_output=True,
    )
    if result.returncode != 0:
        raise Failure(f'Could not connect to the database as the pemly user:\n{result.stderr.strip()}')
    version, authorities = map(int, result.stdout.split())
    if version < MIN_POSTGRES:
        raise Failure(f'PostgreSQL {version} is too old; Pemly needs {MIN_POSTGRES} or newer.')
    return authorities


def local_url(listen, path):
    host, _, port = listen.rpartition(':')
    host = {'0.0.0.0': '127.0.0.1', '[::]': '[::1]'}.get(host, host)
    return f'http://{host}:{port}{path}'


def healthy(listen):
    request = urllib.request.Request(local_url(listen, '/healthz'), headers={'Host': 'localhost'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return json.load(response).get('status') == 'ok'
    except (OSError, ValueError):
        return False


def start_services(listen):
    if not Path('/run/systemd/system').is_dir():
        info('systemd is not running here, so the service was not started.')
        return
    info('Starting Pemly...')
    subprocess.run(['systemctl', 'enable', '--quiet', 'pemly.service', 'pemly-expiry-warnings.timer'], check=True)
    subprocess.run(['systemctl', 'start', 'pemly-expiry-warnings.timer'], check=True)
    # Restart, so that running setup again also picks up an edited configuration.
    started = subprocess.run(['systemctl', 'restart', 'pemly.service'])
    for _ in range(30):
        if started.returncode == 0 and healthy(listen):
            return
        time.sleep(1)
    raise Failure('Pemly did not start. See: journalctl -u pemly')


def ask_domain():
    """Ask for the host name, suggesting this machine's own if it is a full one."""
    if not sys.stdin.isatty():
        raise Failure('--domain is required (example: pemly setup --domain pki.example.com)')
    suggestion = socket.getfqdn().lower()
    if '.' not in suggestion or suggestion.startswith('localhost') or not DOMAIN_PATTERN.fullmatch(suggestion):
        suggestion = ''
    info('Which host name will people use to open Pemly, such as pki.example.com?')
    while True:
        answer = input(f'Host name [{suggestion}]: ' if suggestion else 'Host name: ').strip() or suggestion
        try:
            return valid_domain(answer)
        except argparse.ArgumentTypeError as exc:
            info(exc)


def setup_proxy(name):
    info()
    if subprocess.run([str(PROXY_SCRIPTS / f'setup-{name}.sh')]).returncode != 0:
        raise Failure(
            f'Pemly is running, but {name} was not set up. Fix the problem above, then run: '
            f'{PROXY_SCRIPTS}/setup-{name}.sh'
        )


def cmd_setup(args):
    require_root()
    if ENV_FILE.exists():
        config = read_env()
        if args.domain and args.domain != config.get('PEMLY_DOMAIN'):
            raise Failure(
                f"Pemly is already set up for {config.get('PEMLY_DOMAIN')}. To change that, edit {ENV_FILE} "
                'and run: systemctl restart pemly'
            )
        info(f'Keeping the existing configuration in {ENV_FILE}.')
        if config.get('DATABASE_URL') == LOCAL_DATABASE_URL:
            prepare_local_database()
    else:
        domain = args.domain or ask_domain()
        database_url = args.database_url
        if database_url == '-':
            database_url = getpass.getpass('Database URL: ').strip()
        if database_url:
            if not database_url.startswith(('postgres://', 'postgresql://')):
                raise Failure('--database-url must start with postgres://')
        else:
            prepare_local_database()
            database_url = LOCAL_DATABASE_URL
        if probe_database(database_url):
            raise Failure(
                'This database already holds certificate authorities, but there is no '
                f'{ENV_FILE}.\nTheir private keys can only be read with the original ENCRYPTION_KEY: restore '
                'that file from your backup, then run this again.'
            )
        write_env(render_env(domain, args.listen, database_url))
        info(f'Wrote {ENV_FILE}.')
        config = read_env()

    info('Preparing the database...')
    if manage('migrate', '--noinput', '--verbosity', '0').returncode != 0:
        raise Failure('The database migrations failed.')

    password = os.environ.get('PEMLY_ADMIN_PASSWORD')
    create = ['create_first_admin', '--username', args.admin_username, '--email', args.admin_email]
    if manage(*create, extra_env={'PEMLY_ADMIN_PASSWORD': password} if password else None).returncode != 0:
        raise Failure('Could not create the first administrator.')

    listen = config.get('PEMLY_LISTEN') or DEFAULT_LISTEN
    start_services(listen)

    if args.proxy:
        setup_proxy(args.proxy)
        info()
        info(f"Once {config.get('PEMLY_DOMAIN')} points to this machine in DNS, log in at "
             f"https://{config.get('PEMLY_DOMAIN')}")
    else:
        info()
        info(f'Pemly is running on {listen}, for your reverse proxy only.')
        info('You cannot log in until a proxy serves it over HTTPS. Either run one of:')
        info()
        for name in PROXIES:
            info(f'    {PROXY_SCRIPTS}/setup-{name}.sh')
        info()
        info(f'or adapt an example from {PROXY_SCRIPTS}. Then run: pemly check')
    info()
    info(f'Back up {ENV_FILE} now. Without it, stored private keys cannot be recovered.')


# -----------------------------------------------------------------------------
# Other commands
# -----------------------------------------------------------------------------
def require_setup():
    require_root()
    if not ENV_FILE.exists():
        raise Failure('Pemly is not set up yet. Run: pemly setup --domain pki.example.com')


def cmd_check(args):
    require_setup()
    listen = read_env().get('PEMLY_LISTEN') or DEFAULT_LISTEN
    if not healthy(listen):
        raise Failure(f'Pemly is not answering on {listen}. See: systemctl status pemly; journalctl -u pemly')
    info(f'Pemly is running on {listen}')
    return manage('check_proxy', *(['--url', args.url] if args.url else [])).returncode


def cmd_manage(args):
    require_setup()
    return manage(*args.arguments).returncode


def cmd_issue_cert(args):
    require_setup()
    result = manage('issue_web_cert', *args.arguments)
    if result.returncode == 0:
        info()
        info('To use it with a proxy that a setup script configured, run that script again with:')
        info(f'    --cert {CERT_DIR}/tls.crt --key {CERT_DIR}/tls.key')
    return result.returncode


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog='pemly', description='Manage this Pemly server.')
    commands = parser.add_subparsers(dest='command', required=True, metavar='COMMAND')

    setup = commands.add_parser('setup', help='configure and start Pemly; safe to run again')
    setup.add_argument('--domain', type=valid_domain, help='host name people will use, such as pki.example.com')
    setup.add_argument('--proxy', choices=PROXIES,
                       help='also configure this reverse proxy, which must already be installed')
    setup.add_argument('--database-url', help="existing PostgreSQL server, or '-' to be asked for it "
                                              '(default: PostgreSQL on this machine)')
    setup.add_argument('--listen', type=valid_listen, default=DEFAULT_LISTEN,
                       help='address for your reverse proxy to connect to (default: %(default)s)')
    setup.add_argument('--admin-username', default='admin')
    setup.add_argument('--admin-email', default='')
    setup.set_defaults(function=cmd_setup)

    check = commands.add_parser('check', help='check that Pemly and your reverse proxy work')
    check.add_argument('--url', help='public address (default: https:// and the configured domain)')
    check.set_defaults(function=cmd_check)

    issue = commands.add_parser('issue-cert', add_help=False,
                                help="issue Pemly's own web certificate from one of its CAs")
    issue.set_defaults(function=cmd_issue_cert)

    management = commands.add_parser('manage', add_help=False,
                                     help='run a management command, such as: changepassword admin')
    management.set_defaults(function=cmd_manage)

    # These two hand everything after their name to manage.py, options included.
    if argv and argv[0] in ('manage', 'issue-cert'):
        args = parser.parse_args(argv[:1])
        args.arguments = argv[1:]
    else:
        args = parser.parse_args(argv)

    try:
        return args.function(args) or 0
    except Failure as exc:
        print(f'pemly: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main())
