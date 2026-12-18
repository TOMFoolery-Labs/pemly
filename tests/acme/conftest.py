"""A CA that really signs, and a small ACME client to talk to it."""

import hashlib
import hmac
import json
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from django.test import Client
from django.urls import reverse

from acme import jose, validation
from acme.models import EnrollmentKey, Issuer
from core.models import CAStatus, CAType
from core.signing import issuer as signer
from tests.factories import CertificateAuthorityFactory, UserFactory

BASE = 'http://testserver'


def make_ca(name, parent=None, **fields):
    key = signer.generate_private_key('ecdsa', 256)
    subject = signer.build_subject(name, organization='Test')
    if parent is None:
        certificate = signer.create_root_certificate(key, subject, timedelta(days=3650))
    else:
        certificate = signer.sign_intermediate(parent, signer.create_csr(key, subject), 0, timedelta(days=1825))
    ca = CertificateAuthorityFactory(
        name=name, common_name=name, parent=parent, status=CAStatus.ACTIVE,
        ca_type=CAType.INTERMEDIATE if parent else CAType.ROOT,
        key_algorithm='ecdsa', key_size=256, certificate_pem=certificate, **fields,
    )
    ca.set_private_key(signer.private_key_to_pem(key))
    ca.save()
    return ca


@pytest.fixture
def root(db):
    return make_ca('ACME Test Root')


@pytest.fixture
def ca(root):
    return make_ca('ACME Test Issuing CA', parent=root)


@pytest.fixture
def issuer(ca):
    return Issuer.objects.create(ca=ca, enabled=True)


@pytest.fixture
def owner(db):
    return UserFactory(username='acme-owner')


@pytest.fixture
def enrollment(issuer, owner):
    """An enrollment key for *.corp.example.com, as (key, secret)."""
    return EnrollmentKey.generate(
        issuer=issuer, name='Web servers', allowed_names=['*.corp.example.com', 'www.example.com'], created_by=owner,
    )


@pytest.fixture
def checks(monkeypatch):
    """Replace the network checks. Each call is recorded; set .fail to make them fail."""
    class Checks:
        fail = None
        http = []
        dns = []

    record = Checks()
    record.http, record.dns = [], []

    def check_http(host, token, expected):
        record.http.append((host, token, expected))
        if record.fail:
            raise validation.CheckFailed('unauthorized', record.fail)

    def check_dns(name, expected):
        record.dns.append((name, expected))
        if record.fail:
            raise validation.CheckFailed('unauthorized', record.fail)

    monkeypatch.setattr(validation, 'check_http', check_http)
    monkeypatch.setattr(validation, 'check_dns', check_dns)
    return record


def account_jwk(key) -> dict:
    numbers = key.public_key().public_numbers()
    if isinstance(key, rsa.RSAPrivateKey):
        return {
            'kty': 'RSA',
            'n': jose.b64encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, 'big')),
            'e': jose.b64encode(numbers.e.to_bytes(3, 'big')),
        }
    size = (key.curve.key_size + 7) // 8
    return {
        'kty': 'EC', 'crv': {256: 'P-256', 384: 'P-384', 521: 'P-521'}[key.curve.key_size],
        'x': jose.b64encode(numbers.x.to_bytes(size, 'big')), 'y': jose.b64encode(numbers.y.to_bytes(size, 'big')),
    }


def sign(key, protected: dict, payload) -> dict:
    """Build a flattened JWS. A payload of None is the empty one that marks a read."""
    encoded_header = jose.b64encode(json.dumps(protected).encode())
    encoded_payload = '' if payload is None else jose.b64encode(json.dumps(payload).encode())
    message = f'{encoded_header}.{encoded_payload}'.encode()
    if isinstance(key, bytes):
        signature = hmac.new(key, message, hashlib.sha256).digest()
    elif isinstance(key, rsa.RSAPrivateKey):
        from cryptography.hazmat.primitives.asymmetric import padding
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    else:
        digest = {256: hashes.SHA256, 384: hashes.SHA384, 521: hashes.SHA512}[key.curve.key_size]
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(digest())))
        size = (key.curve.key_size + 7) // 8
        signature = r.to_bytes(size, 'big') + s.to_bytes(size, 'big')
    return {'protected': encoded_header, 'payload': encoded_payload, 'signature': jose.b64encode(signature)}


def algorithm(key) -> str:
    if isinstance(key, rsa.RSAPrivateKey):
        return 'RS256'
    return {256: 'ES256', 384: 'ES384', 521: 'ES512'}[key.curve.key_size]


def make_csr(names, key=None, subject=None, extensions=()):
    key = key or ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        subject or x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    )
    builder = builder.add_extension(x509.SubjectAlternativeName([
        name if isinstance(name, x509.GeneralName) else x509.DNSName(name) for name in names
    ]), critical=False)
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    return key, builder.sign(key, hashes.SHA256())


class AcmeClient:
    """Just enough of an ACME client to exercise the server, one request at a time."""

    def __init__(self, issuer, key=None):
        self.http = Client()
        self.ca_id = issuer.ca_id
        self.key = key or ec.generate_private_key(ec.SECP256R1())
        self.jwk = account_jwk(self.key)
        self.kid = None
        self.replay_nonce = None

    def url(self, name, *args):
        return BASE + reverse(f'acme:{name}', args=[self.ca_id, *args])

    def nonce(self):
        if self.replay_nonce is None:
            self.replay_nonce = self.http.head(self.url('new-nonce'))['Replay-Nonce']
        nonce, self.replay_nonce = self.replay_nonce, None
        return nonce

    def envelope(self, url, payload, key=None, **header):
        """The signed body for a request, without sending it."""
        key = key or self.key
        protected = {'alg': algorithm(key), 'nonce': self.nonce(), 'url': url}
        if 'jwk' not in header and 'kid' not in header:
            header = {'kid': self.kid} if self.kid else {'jwk': self.jwk}
        return sign(key, {**protected, **header}, payload)

    def send(self, url, body, content_type='application/jose+json'):
        response = self.http.post(url, json.dumps(body), content_type=content_type)
        self.replay_nonce = response.get('Replay-Nonce')
        return response

    def post(self, url, payload=None, **kwargs):
        return self.send(url, self.envelope(url, payload, **kwargs))

    # What a real client does, step by step ------------------------------------------
    def binding(self, enrollment, url=None, jwk=None, secret=None):
        key, real_secret = enrollment
        protected = {'alg': 'HS256', 'kid': key.key_id, 'url': url or self.url('new-account')}
        return sign(jose.b64decode(secret or real_secret), protected, jwk or self.jwk)

    def register(self, enrollment, **payload):
        response = self.post(self.url('new-account'), {
            'termsOfServiceAgreed': True, 'externalAccountBinding': self.binding(enrollment), **payload,
        })
        if response.status_code in (200, 201):
            self.kid = response['Location']
        return response

    def order(self, *names):
        return self.post(self.url('new-order'), {'identifiers': [{'type': 'dns', 'value': name} for name in names]})

    def prove(self, order_response, kind='http-01'):
        """Ask for every name in an order to be checked. Returns the challenge responses."""
        responses = []
        for url in order_response.json()['authorizations']:
            authorization = self.post(url).json()
            challenge = next(c for c in authorization['challenges'] if c['type'] == kind)
            responses.append(self.post(challenge['url'], {}))
        return responses

    def finalize(self, order_response, csr):
        return self.post(order_response.json()['finalize'], {'csr': jose.b64encode(csr.public_bytes(Encoding.DER))})

    def issue(self, *names, key=None):
        """The whole sequence. Returns the issued chain as certificate objects."""
        order = self.order(*names)
        assert order.status_code == 201, order.content
        kind = 'dns-01' if any(name.startswith('*.') for name in names) else 'http-01'
        self.prove(order, kind)
        _, csr = make_csr(list(names), key=key)
        done = self.finalize(order, csr)
        assert done.status_code == 200, done.content
        chain = self.post(done.json()['certificate'])
        assert chain.status_code == 200, chain.content
        return x509.load_pem_x509_certificates(chain.content)


@pytest.fixture
def client(issuer):
    return AcmeClient(issuer)


@pytest.fixture
def registered(client, enrollment, checks):
    assert client.register(enrollment).status_code == 201
    return client
