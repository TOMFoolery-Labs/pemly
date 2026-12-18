"""Reading signed requests, and the rules for which names a key allows."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from acme import jose, policy
from tests.acme.conftest import account_jwk, sign

# RFC 7515, appendix A.3: a message signed with ES256, and the key that signed it
RFC_KEY = {
    'kty': 'EC', 'crv': 'P-256',
    'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
    'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
}
RFC_MESSAGE = {
    'protected': 'eyJhbGciOiJFUzI1NiJ9',
    'payload': 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
    'signature': 'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q',
}


def test_the_rfc_example_verifies():
    message = jose.Jws(json.dumps(RFC_MESSAGE).encode())

    message.verify(jose.load_jwk(RFC_KEY))

    assert message.payload == {'iss': 'joe', 'exp': 1300819380, 'http://example.com/is_root': True}


def test_a_changed_message_does_not_verify():
    changed = {**RFC_MESSAGE, 'payload': jose.b64encode(b'{"iss":"mallory"}')}

    with pytest.raises(jose.JoseError, match='signature is not valid'):
        jose.Jws(json.dumps(changed).encode()).verify(jose.load_jwk(RFC_KEY))


def test_a_signature_from_another_key_does_not_verify():
    other = ec.generate_private_key(ec.SECP256R1())
    message = jose.Jws(json.dumps(sign(other, {'alg': 'ES256'}, {})).encode())

    with pytest.raises(jose.JoseError):
        message.verify(jose.load_jwk(RFC_KEY))


def test_thumbprints_ignore_member_order_and_extras():
    shuffled = {'y': RFC_KEY['y'], 'use': 'sig', 'x': RFC_KEY['x'], 'crv': 'P-256', 'kty': 'EC', 'kid': 'anything'}

    assert jose.thumbprint(shuffled) == jose.thumbprint(RFC_KEY)
    assert jose.thumbprint(account_jwk(ec.generate_private_key(ec.SECP256R1()))) != jose.thumbprint(RFC_KEY)
    assert len(jose.b64decode(jose.thumbprint(RFC_KEY))) == 32


@pytest.mark.parametrize('jwk', [
    None, 'key', {}, {'kty': 'oct', 'k': 'AAAA'}, {'kty': 'OKP', 'crv': 'Ed25519', 'x': 'AAAA'},
    {'kty': 'EC', 'crv': 'P-256', 'x': 'AAAA', 'y': 'AAAA'},  # not on the curve
    {'kty': 'EC', 'crv': 'secp256k1', 'x': RFC_KEY['x'], 'y': RFC_KEY['y']},
    {'kty': 'RSA', 'n': jose.b64encode(b'\xff' * 64), 'e': 'AQAB'},  # 512 bits
    {'kty': 'RSA', 'n': 'not base64!', 'e': 'AQAB'},
    {**RFC_KEY, 'd': 'AAAA'},  # a private key
])
def test_unusable_keys_are_refused(jwk):
    with pytest.raises(jose.JoseError):
        jose.load_jwk(jwk)


@pytest.mark.parametrize('body', [
    b'', b'[]', b'not json', b'{"protected": 5, "payload": "", "signature": ""}',
    b'{"protected": "e30", "payload": "", "signature": "AA=="}',  # padded
    b'{"protected": "e30", "payload": "", "signature": "AA", "header": {"kid": "x"}}',
    b'{"payload": "", "signatures": [{"protected": "e30", "signature": "AA"}]}',
    b'{"protected": "W10", "payload": "", "signature": "AA"}',  # header is a list
])
def test_malformed_requests_are_refused(body):
    with pytest.raises(jose.JoseError):
        jose.Jws(body)


PATTERNS = ['*.corp.example.com', 'www.example.com']


@pytest.mark.parametrize('name', [
    'web1.corp.example.com', 'a.b.corp.example.com', '*.corp.example.com', '*.b.corp.example.com', 'www.example.com',
])
def test_names_a_key_allows(name):
    assert policy.allowed(name, PATTERNS)


@pytest.mark.parametrize('name', [
    'corp.example.com',  # the suffix itself was not listed
    'example.com', '*.example.com', '*.www.example.com', 'evilcorp.example.com', 'xcorp.example.com',
    'corp.example.com.evil.net', 'web1.corp.example.org', 'www.example.com.evil.net',
])
def test_names_a_key_does_not_allow(name):
    assert not policy.allowed(name, PATTERNS)


def test_no_patterns_allow_nothing():
    assert not policy.allowed('web1.corp.example.com', [])


@pytest.mark.parametrize('raw,normalised', [
    ('Web1.Corp.Example.COM.', 'web1.corp.example.com'), (' *.corp.example.com ', '*.corp.example.com'),
])
def test_names_are_normalised(raw, normalised):
    assert policy.normalise(raw) == normalised


@pytest.mark.parametrize('name', [
    '', 'intranet', '10.0.0.5', '*', '*.*.example.com', 'a.*.example.com', '-a.example.com', 'a_b.example.com',
    'a..example.com', 'exa mple.com', 'example.com/x', 'bücher.example.com', 'a' * 64 + '.example.com',
    '.'.join(['a' * 60] * 5), 5, None,
])
def test_invalid_names_are_refused(name):
    with pytest.raises(policy.InvalidName):
        policy.normalise(name)
