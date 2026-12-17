"""
Certificates issued by Pemly match the ones CFSSL used to issue for it.

cfssl_certificates.json holds certificates made by CFSSL 1.6.5 with the configuration
Pemly passed it, for every profile and CA key type. Each test issues the same thing
from the same CSR and compares everything that is not inherently different, such as
serial numbers and the CA's own key.
"""

import json
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from core.signing import issuer

CFSSL = json.loads((Path(__file__).parent / 'cfssl_certificates.json').read_text())
KEY_SPECS = [('rsa', 2048), ('rsa', 4096), ('ecdsa', 256), ('ecdsa', 384)]
OCSP_URL = 'http://ocsp.example.com/'


def load(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def describe(cert):
    """Everything about a certificate that should not depend on who made it."""
    extensions = {}
    for extension in cert.extensions:
        value = extension.value
        if isinstance(value, x509.AuthorityKeyIdentifier):
            value = 'issuer'  # checked against the issuer separately
        elif isinstance(value, x509.SubjectAlternativeName):
            value = list(value)
        extensions[extension.oid.dotted_string] = (extension.critical, value)
    return {
        'version': cert.version,
        'subject': {(a.oid.dotted_string, a.value) for a in cert.subject},
        'issuer': {(a.oid.dotted_string, a.value) for a in cert.issuer},
        'hash': cert.signature_hash_algorithm.name,
        'signature': cert.signature_algorithm_oid,
        'lifetime': cert.not_valid_after_utc - cert.not_valid_before_utc,
        'extensions': extensions,
    }


@pytest.fixture(scope='module', params=KEY_SPECS, ids=lambda spec: '-'.join(map(str, spec)))
def ca(request):
    algorithm, size = request.param
    key = issuer.generate_private_key(algorithm, size)
    subject = issuer.build_subject(
        'Example Root', 'Example Org', 'IT', country='US', state='Minnesota', locality='Minneapolis'
    )
    pem = issuer.create_root_certificate(key, subject, timedelta(hours=87600))
    return SimpleNamespace(
        certificate_pem=pem, signing_key=lambda: key, expected=f'{algorithm}-{size}'
    )


def assert_issued_by(cert, ca):
    root = load(ca.certificate_pem)
    cert.verify_directly_issued_by(root)
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert aki.key_identifier == ski.digest


def test_root(ca):
    ours = describe(load(ca.certificate_pem))
    theirs = describe(load(CFSSL['roots'][ca.expected]))
    # The key identifier is derived from the key, and these are different keys.
    for side in (ours, theirs):
        critical, _ = side['extensions'].pop(x509.SubjectKeyIdentifier.oid.dotted_string)
        assert critical is False
    assert ours == theirs


@pytest.mark.parametrize('profile', [
    'default', 'server_tls', 'client_auth', 'email_protection', 'document_signing',
])
def test_profile(ca, profile):
    cert = load(issuer.sign_csr(
        ca, CFSSL['csr'], profile, timedelta(hours=8760), hosts=CFSSL['hosts'], ocsp_url=OCSP_URL
    ))
    assert_issued_by(cert, ca)
    assert describe(cert) == describe(load(CFSSL['leaves'][ca.expected][profile]))


def test_user_authentication_adds_only_the_smart_card_usage(ca):
    """CFSSL silently dropped this usage; it is the one intended difference."""
    cert = load(issuer.sign_csr(
        ca, CFSSL['csr'], 'user_authentication', timedelta(hours=8760),
        hosts=CFSSL['hosts'], ocsp_url=OCSP_URL,
    ))
    assert_issued_by(cert, ca)
    ours, theirs = describe(cert), describe(load(CFSSL['leaves'][ca.expected]['user_authentication']))
    eku = x509.ExtendedKeyUsage.oid.dotted_string

    assert list(theirs['extensions'].pop(eku)[1]) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert list(ours['extensions'].pop(eku)[1]) == [
        ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SMARTCARD_LOGON,
    ]
    assert ours == theirs


def test_sans_come_from_the_csr_when_no_hosts_are_given(ca):
    cert = load(issuer.sign_csr(ca, CFSSL['csr'], 'server_tls', timedelta(hours=48)))
    assert describe(cert) == describe(load(CFSSL['leaves'][ca.expected]['sans_from_csr']))


@pytest.mark.parametrize('path_length', [0, 1])
def test_intermediate(ca, path_length):
    cert = load(issuer.sign_intermediate(
        ca, CFSSL['csr_without_sans'], path_length, timedelta(hours=43800)
    ))
    assert_issued_by(cert, ca)
    assert describe(cert) == describe(load(CFSSL['leaves'][ca.expected][f'intermediate_{path_length}']))


def test_ocsp_responder(ca):
    cert = load(issuer.sign_ocsp_responder(ca, CFSSL['csr_without_sans'], timedelta(hours=8760)))
    assert_issued_by(cert, ca)
    assert describe(cert) == describe(load(CFSSL['leaves'][ca.expected]['ocsp_responder']))
