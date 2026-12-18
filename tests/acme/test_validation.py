"""The checks that make Pemly connect to other machines, against real local servers."""

import ipaddress
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dns.resolver
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acme import validation
from acme.validation import CheckFailed, check_dns, check_http, forbidden, resolve

HOST = 'web1.corp.example.com'
TOKEN = 'tok_en-123'
PATH = f'/.well-known/acme-challenge/{TOKEN}'
EXPECTED = f'{TOKEN}.thumbprint'
SECRET_PAGE = 'internal page that must stay internal'


# -----------------------------------------------------------------------------
# Which addresses
# -----------------------------------------------------------------------------
@pytest.mark.parametrize('address', [
    '127.0.0.1', '127.8.9.10', '::1', '0.0.0.0', '::',
    '169.254.169.254',  # cloud credentials
    '169.254.0.7', 'fe80::1',
    '::ffff:127.0.0.1', '::ffff:169.254.169.254',
    '224.0.0.1', 'ff02::1', '240.0.0.1', '255.255.255.255',
])
def test_addresses_pemly_never_connects_to(address):
    assert forbidden(address)


@pytest.mark.parametrize('address', ['10.0.0.5', '192.168.1.10', '172.16.4.4', '8.8.8.8', 'fd00::5', '2001:db8::1'])
def test_ordinary_addresses_are_allowed(address):
    assert not forbidden(address)


def test_administrators_can_block_more(settings):
    settings.ACME_BLOCKED_NETWORKS = [ipaddress.ip_network('10.0.9.0/24'), ipaddress.ip_network('fd00:9::/32')]

    assert forbidden('10.0.9.20') and forbidden('fd00:9::1') and forbidden('::ffff:10.0.9.20')
    assert not forbidden('10.0.8.20')


def names_resolve_to(monkeypatch, *addresses):
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        # Connecting to an address also comes through here, and must still work
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, 0)) for address in addresses]
        return real(host, *args, **kwargs)
    monkeypatch.setattr(socket, 'getaddrinfo', getaddrinfo)


@pytest.mark.parametrize('addresses', [['127.0.0.1'], ['10.0.0.5', '169.254.169.254']])
def test_a_name_with_any_forbidden_address_is_refused(monkeypatch, addresses):
    names_resolve_to(monkeypatch, *addresses)

    with pytest.raises(CheckFailed, match='does not connect to'):
        resolve(HOST)


def test_a_name_that_does_not_resolve(monkeypatch):
    def getaddrinfo(*args, **kwargs):
        raise socket.gaierror()
    monkeypatch.setattr(socket, 'getaddrinfo', getaddrinfo)

    with pytest.raises(CheckFailed, match='does not resolve'):
        resolve(HOST)


# -----------------------------------------------------------------------------
# http-01
# -----------------------------------------------------------------------------
class Site:
    """A web server on this machine, standing in for the one being checked."""

    def __init__(self, tls=False):
        site = self
        self.requests = []
        self.routes = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.requests.append((self.path, self.headers.get('Host')))
                status, headers, body = site.routes.get(self.path, (404, {}, 'not found'))
                if callable(body):
                    body = body()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        if tls:
            self.server.socket = self_signed_context().wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def serve(self, path, body, status=200, **headers):
        self.routes[path] = (status, headers, body)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def self_signed_context():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'not-the-right-name.example')])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.pem') as pem:
        pem.write(certificate.public_bytes(serialization.Encoding.PEM))
        pem.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        pem.flush()
        context.load_cert_chain(pem.name)
    return context


@pytest.fixture
def site(monkeypatch):
    """The machine being checked: HOST resolves to it, on whatever port it got."""
    site = Site()
    monkeypatch.setattr(validation, 'HTTP_PORT', site.port)
    # Only for these tests, which have nowhere else to run a server
    monkeypatch.setattr(validation, 'forbidden', lambda address: False)
    names_resolve_to(monkeypatch, '127.0.0.1')
    yield site
    site.close()


@pytest.fixture
def tls_site(site, monkeypatch):
    tls = Site(tls=True)
    monkeypatch.setattr(validation, 'HTTPS_PORT', tls.port)
    yield tls
    tls.close()


def refused(match):
    return pytest.raises(CheckFailed, match=match)


def test_the_right_answer_passes(site):
    site.serve(PATH, EXPECTED + '\n')

    check_http(HOST, TOKEN, EXPECTED)

    assert site.requests == [(PATH, HOST)]


@pytest.mark.parametrize('body', ['something else', EXPECTED + 'x', '', 'x' * 5000])
def test_a_wrong_answer_fails_without_repeating_it(site, body):
    site.serve(PATH, body or SECRET_PAGE)
    if not body:
        site.serve(PATH, '')

    with refused('did not answer the check with the expected value') as caught:
        check_http(HOST, TOKEN, EXPECTED)
    assert SECRET_PAGE not in str(caught.value.problem)


def test_an_error_page_fails_without_repeating_it(site):
    site.serve(PATH, SECRET_PAGE, status=403)

    with refused('HTTP 403') as caught:
        check_http(HOST, TOKEN, EXPECTED)
    assert SECRET_PAGE not in str(caught.value.problem)


def test_nothing_listening_fails(site):
    site.close()

    with refused('Could not connect'):
        check_http(HOST, TOKEN, EXPECTED)


def test_the_usual_redirect_to_https_is_followed(site, tls_site):
    site.serve(PATH, '', status=301, Location=f'https://{HOST}{PATH}')
    tls_site.serve(PATH, EXPECTED)

    check_http(HOST, TOKEN, EXPECTED)

    # The certificate there is self-signed and for another name: it cannot have a real one yet
    assert tls_site.requests == [(PATH, HOST)]


def test_a_relative_redirect_is_followed(site):
    site.serve(PATH, '', status=302, Location='/elsewhere?x=1')
    site.serve('/elsewhere?x=1', EXPECTED)

    check_http(HOST, TOKEN, EXPECTED)


@pytest.mark.parametrize('location', [
    'http://intranet.corp.example.com/admin/delete-everything',
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    f'http://{HOST}:8080/',
    f'http://{HOST}:22/',
    f'ftp://{HOST}/',
    'file:///etc/passwd',
    f'//other.example.com{PATH}',
    f'http://{HOST}.evil.example/',
    'http://user@other.example.com/',
    f'http://{HOST}:notaport/',
])
def test_a_redirect_anywhere_else_is_not_followed(site, location):
    other = Site()
    site.serve(PATH, '', status=302, Location=location.replace(':8080', f':{other.port}'))
    other.serve('/', EXPECTED)

    with refused('redirects somewhere other than itself'):
        check_http(HOST, TOKEN, EXPECTED)
    assert other.requests == [] and len(site.requests) == 1
    other.close()


def test_redirects_are_not_followed_forever(site):
    site.serve(PATH, '', status=302, Location=PATH)

    with refused('too many times'):
        check_http(HOST, TOKEN, EXPECTED)
    assert len(site.requests) == validation.MAX_REDIRECTS + 1


def test_a_server_that_stalls_is_given_up_on(site, monkeypatch):
    monkeypatch.setattr(validation, 'REQUEST_DEADLINE', 0.3)
    monkeypatch.setattr(validation, 'CONNECT_TIMEOUT', 30)

    def stall():
        time.sleep(3)
        return EXPECTED
    site.serve(PATH, stall)

    started = time.monotonic()
    with refused('Could not connect'):
        check_http(HOST, TOKEN, EXPECTED)
    assert time.monotonic() - started < 2.5


# -----------------------------------------------------------------------------
# dns-01
# -----------------------------------------------------------------------------
class Text:
    def __init__(self, *strings):
        self.strings = [string.encode() for string in strings]


def txt_records(monkeypatch, result):
    asked = []

    def resolve(self, name, kind):
        asked.append((name, kind))
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(dns.resolver.Resolver, 'resolve', resolve)
    return asked


def test_the_right_record_passes(monkeypatch):
    asked = txt_records(monkeypatch, [Text('v=spf1 -all'), Text('expected-digest')])

    check_dns('corp.example.com', 'expected-digest')

    assert asked == [('_acme-challenge.corp.example.com', 'TXT')]


def test_a_record_split_into_strings_is_joined(monkeypatch):
    txt_records(monkeypatch, [Text('expected-', 'digest')])

    check_dns('corp.example.com', 'expected-digest')


@pytest.mark.parametrize('result,message', [
    ([Text('something else')], 'does not have the expected value'),
    (dns.resolver.NXDOMAIN(), 'There is no TXT record'),
    (dns.resolver.NoAnswer(), 'There is no TXT record'),
    (dns.resolver.LifetimeTimeout(), 'Could not look up'),
    (dns.resolver.NoNameservers(), 'Could not look up'),
])
def test_dns_failures(monkeypatch, result, message):
    txt_records(monkeypatch, result)

    with refused(message):
        check_dns('corp.example.com', 'expected-digest')
