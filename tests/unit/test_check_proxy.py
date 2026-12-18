"""Tests for check_proxy and the report /healthz gives it."""

import json
import ssl
from io import StringIO
from unittest.mock import patch

import pytest
from django.core import signing
from django.core.management import CommandError, call_command
from django.test import Client, override_settings

from core.management.commands.check_proxy import Command
from core.views.health import PROXY_CHECK_HEADER, PROXY_CHECK_SALT

pytestmark = pytest.mark.django_db

PRODUCTION = override_settings(
    ALLOWED_HOSTS=['pki.example.com', '127.0.0.1'],
    SECURE_PROXY_SSL_HEADER=('HTTP_X_FORWARDED_PROTO', 'https'),
    SECURE_SSL_REDIRECT=True,
    TRUST_X_FORWARDED_FOR=True,
)

GOOD_PROXY = {'Host': 'pki.example.com', 'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.7'}


def check(proxy_headers, trusted=True, plain_http_passes_revocation=True):
    """Run the command against a pretend proxy that sends these headers to the real app."""

    def get(self, path, headers=None, secure=True, context=None):
        if secure and not trusted and context.verify_mode != ssl.CERT_NONE:
            error = ssl.SSLCertVerificationError('self-signed')
            error.verify_message = 'self-signed certificate'
            raise error
        if not secure and not (plain_http_passes_revocation and path == '/crl/'):
            return 301, 'https://pki.example.com/', b''
        if not secure:
            proxy = {**proxy_headers, 'X-Forwarded-Proto': 'http'}
            response = Client(headers=proxy).get(path)
            return response.status_code, response.headers.get('Location', ''), response.content
        sent = {**(headers or {}), **proxy_headers}
        sent = {name: value for name, value in sent.items() if value is not None}
        response = Client(headers=sent).get(path)
        return response.status_code, response.headers.get('Location', ''), response.content

    output = StringIO()
    error = None
    with PRODUCTION, patch.object(Command, 'get', get), patch('socket.getaddrinfo'):
        try:
            call_command('check_proxy', url='https://pki.example.com', stdout=output)
        except CommandError as exc:
            error = str(exc)
    return output.getvalue(), error


def test_a_correct_proxy_passes():
    output, error = check(GOOD_PROXY)

    assert error is None, output
    assert '203.0.113.7' in output
    assert 'FAIL' not in output and 'WARN' not in output


def test_a_proxy_that_redirects_the_crl_is_warned_about():
    output, error = check(GOOD_PROXY, plain_http_passes_revocation=False)

    assert error is None, output
    assert 'Let /crl/, /ca/.../crl/ and /ocsp/ through on port 80' in output


def test_the_crl_check_passes_before_and_after_there_is_a_ca():
    from tests.acme.conftest import make_ca

    assert 'served over plain http://' in check(GOOD_PROXY)[0]
    make_ca('Root')
    assert 'served over plain http://' in check(GOOD_PROXY)[0]


def test_an_untrusted_certificate_is_only_a_warning():
    output, error = check(GOOD_PROXY, trusted=False)

    assert error is None, output
    assert 'does not trust the certificate' in output


@pytest.mark.parametrize('change,expected', [
    ({'Host': '127.0.0.1'}, 'must pass on the original'),
    ({'Host': 'other.example.com'}, 'rejected the host name'),
    ({'X-Forwarded-Proto': None}, 'must set X-Forwarded-Proto'),
    ({'X-Forwarded-For': None}, 'must set X-Forwarded-For'),
    ({'X-Forwarded-For': '192.0.2.123'}, 'can forge the address'),
])
def test_a_wrong_header_fails(change, expected):
    output, error = check({**GOOD_PROXY, **change})

    assert error is not None
    assert expected in output


def test_the_visitors_own_header_before_the_proxys_is_fine():
    """Apache and most load balancers append instead of replacing."""
    output, error = check({**GOOD_PROXY, 'X-Forwarded-For': '192.0.2.123, 203.0.113.7'})

    assert error is None, output
    assert 'as 203.0.113.7' in output


@pytest.mark.parametrize('token', [
    None, 'forged', signing.TimestampSigner(salt='something else').sign('check'),
])
def test_health_reports_nothing_without_a_valid_token(client, token):
    response = client.get('/healthz', headers={PROXY_CHECK_HEADER: token} if token else {})

    assert response.status_code == 200
    assert 'proxy' not in json.loads(response.content)


def test_health_token_expires(client):
    with patch('django.core.signing.time.time', return_value=1_000_000):
        token = signing.TimestampSigner(salt=PROXY_CHECK_SALT).sign('check')

    response = client.get('/healthz', headers={PROXY_CHECK_HEADER: token})

    assert 'proxy' not in json.loads(response.content)
