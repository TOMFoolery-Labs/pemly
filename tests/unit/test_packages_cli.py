"""Tests for the `pemly` command in the Linux packages.

The parts that need a real system are covered by deploy/packages/test.
"""

import argparse
import importlib.util
import io
import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import pytest
from cryptography.fernet import Fernet
from dotenv import dotenv_values

PATH = Path(__file__).resolve().parents[2] / 'deploy' / 'packages' / 'pemly_cli.py'
spec = importlib.util.spec_from_file_location('pemly_cli', PATH)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


def parsed(**overrides):
    values = {'domain': 'pki.example.com', 'listen': cli.DEFAULT_LISTEN, 'database_url': cli.LOCAL_DATABASE_URL}
    return dotenv_values(stream=io.StringIO(cli.render_env(**{**values, **overrides})))


def test_generated_configuration_is_usable():
    config = parsed()

    Fernet(config['ENCRYPTION_KEY'])
    assert len(config['DJANGO_SECRET_KEY']) >= 50
    assert config['DJANGO_ALLOWED_HOSTS'] == 'pki.example.com,localhost,127.0.0.1'
    assert config['CSRF_TRUSTED_ORIGINS'] == 'https://pki.example.com'
    assert config['USE_X_FORWARDED_PROTO'] == config['TRUST_X_FORWARDED_FOR'] == 'true'


def test_secrets_differ_every_time():
    assert parsed()['ENCRYPTION_KEY'] != parsed()['ENCRYPTION_KEY']


def test_database_passwords_survive_dotenv():
    """dotenv would otherwise expand variables and cut the value at a comment."""
    url = 'postgres://pemly:a${HOME}b%23c #d@db.example.com/pemly'

    stored = parsed(database_url=url)['DATABASE_URL']

    assert '$' not in stored
    assert unquote(stored) == unquote(url)


@pytest.mark.parametrize('url', ["postgres://a'b@c/d", 'postgres://a@c/d\nENCRYPTION_KEY=x'])
def test_database_url_cannot_break_out_of_its_quotes(url):
    with pytest.raises(cli.Failure):
        parsed(database_url=url)


def test_the_configuration_file_is_never_overwritten(tmp_path, monkeypatch):
    existing = tmp_path / 'pemly.env'
    existing.write_text('ENCRYPTION_KEY=original')
    monkeypatch.setattr(cli, 'ENV_FILE', existing)

    with pytest.raises(FileExistsError):
        cli.write_env('ENCRYPTION_KEY=new')
    assert existing.read_text() == 'ENCRYPTION_KEY=original'


@pytest.mark.parametrize('value', ['', 'bad name', 'a..b', '-a.example.com', 'a|b', 'a;b', 'x' * 64 + '.com'])
def test_bad_domains_are_rejected(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.valid_domain(value)


def test_domains_are_normalised():
    assert cli.valid_domain(' PKI.Example.com ') == 'pki.example.com'


@pytest.mark.parametrize('value,url', [
    ('127.0.0.1:8000', 'http://127.0.0.1:8000/healthz'),
    ('0.0.0.0:9000', 'http://127.0.0.1:9000/healthz'),
    ('[::]:8000', 'http://[::1]:8000/healthz'),
])
def test_listen_addresses(value, url):
    assert cli.local_url(cli.valid_listen(value), '/healthz') == url


@pytest.mark.parametrize('value', ['8000', '127.0.0.1', '127.0.0.1:0', '127.0.0.1:99999', 'unix:/run/x'])
def test_bad_listen_addresses_are_rejected(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.valid_listen(value)


@pytest.fixture
def terminal(monkeypatch):
    """Pretend that somebody is typing the given answers."""
    def use(hostname, *answers):
        answers = iter(answers)
        monkeypatch.setattr(cli.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        monkeypatch.setattr(cli.socket, 'getfqdn', lambda: hostname)
        monkeypatch.setattr('builtins.input', lambda prompt: next(answers))
    return use


@pytest.mark.parametrize('hostname,answers,domain', [
    ('pki.example.com', [''], 'pki.example.com'),
    ('pki.example.com', ['other.example.com'], 'other.example.com'),
    # Not worth suggesting, so an empty answer is asked again
    ('localhost.localdomain', ['', 'bad name', 'pki.example.com'], 'pki.example.com'),
    ('pemly', ['', 'pki.example.com'], 'pki.example.com'),
])
def test_setup_asks_for_the_domain(terminal, hostname, answers, domain):
    terminal(hostname, *answers)

    assert cli.ask_domain() == domain


def test_the_domain_is_not_asked_for_without_a_terminal(monkeypatch):
    monkeypatch.setattr(cli.sys, 'stdin', io.StringIO())

    with pytest.raises(cli.Failure, match='--domain is required'):
        cli.ask_domain()


def test_a_proxy_that_fails_is_reported(monkeypatch):
    monkeypatch.setattr(cli.subprocess, 'run', lambda command: SimpleNamespace(returncode=1))

    with pytest.raises(cli.Failure, match='Pemly is running, but nginx was not set up'):
        cli.setup_proxy('nginx')


@pytest.mark.skipif(os.geteuid() == 0, reason='runs as root')
def test_explains_that_root_is_needed(capsys):
    assert cli.main(['setup', '--domain', 'pki.example.com']) == 1
    assert 'sudo' in capsys.readouterr().err
