"""Input handling in the certificate issuer."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from core.signing import SigningError, issuer


@pytest.fixture(scope='module')
def ca():
    key = issuer.generate_private_key('ecdsa', 256)
    pem = issuer.create_root_certificate(key, issuer.build_subject('Root'), timedelta(days=1))
    return SimpleNamespace(certificate_pem=pem, signing_key=lambda: key)


def test_requested_ca_privileges_are_ignored(ca):
    """A requester must not be able to turn an approved CSR into a CA certificate."""
    key = issuer.generate_private_key('ecdsa', 256)
    upn = x509.OtherName(x509.ObjectIdentifier('1.3.6.1.4.1.311.20.2.3'), b'\x0c\x05admin')
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(issuer.build_subject('evil.example.com'))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('evil.example.com'), upn]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(Encoding.PEM).decode()
    )
    cert = x509.load_pem_x509_certificate(
        issuer.sign_csr(ca, csr, 'server_tls', timedelta(days=1)).encode()
    )

    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign is False
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(san) == [x509.DNSName('evil.example.com')]


def test_csr_with_a_bad_signature_is_rejected(ca):
    key = issuer.generate_private_key('ecdsa', 256)
    der = bytearray(x509.load_pem_x509_csr(
        issuer.create_csr(key, issuer.build_subject('a.example.com')).encode()
    ).public_bytes(Encoding.DER))
    der[der.index(b'a.example.com')] = ord('b')
    tampered = x509.load_der_x509_csr(bytes(der)).public_bytes(Encoding.PEM).decode()

    with pytest.raises(SigningError, match='signature'):
        issuer.sign_csr(ca, tampered, 'server_tls', timedelta(days=1))


@pytest.mark.parametrize('algorithm,size', [('rsa', 256), ('rsa', 1024), ('ecdsa', 4096), ('dsa', 2048)])
def test_unsupported_keys_are_rejected(algorithm, size):
    with pytest.raises(SigningError, match='Unsupported key'):
        issuer.generate_private_key(algorithm, size)


def test_invalid_names_are_reported(ca):
    with pytest.raises(SigningError, match='subject alternative name'):
        issuer.build_san(['bücher.example.com'])
    with pytest.raises(SigningError, match='subject'):
        issuer.build_subject('a.example.com', country='USA')


def test_duplicate_hosts_are_collapsed():
    assert len(list(issuer.build_san(['a.example.com', 'a.example.com']))) == 1


def test_private_keys_keep_the_format_cfssl_returned():
    rsa_pem = issuer.private_key_to_pem(issuer.generate_private_key('rsa', 2048))
    ec_pem = issuer.private_key_to_pem(issuer.generate_private_key('ecdsa', 256))
    assert rsa_pem.startswith('-----BEGIN RSA PRIVATE KEY-----')
    assert ec_pem.startswith('-----BEGIN EC PRIVATE KEY-----')
