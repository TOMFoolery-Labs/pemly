"""Certificates say where their revocation list is, and the list is one clients accept."""

import shutil
import subprocess
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import AuthorityInformationAccessOID
from django.test import Client
from django.urls import reverse

from acme.models import EnrollmentKey, Issuer
from core.models import Certificate, CertificateStatus
from core.signing import issuer as signer
from tests.acme.conftest import AcmeClient, make_ca
from tests.factories import UserFactory

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def public_address(settings):
    settings.CRL_BASE_URL = 'http://pki.example.com'


@pytest.fixture
def root():
    return make_ca('Root')


@pytest.fixture
def ca(root):
    return make_ca('Issuing CA', parent=root)


def issue(ca, name='web1.example.com', **kwargs):
    """Issue a certificate and record it, as the views do."""
    key = signer.generate_private_key('ecdsa', 256)
    csr = signer.create_csr(key, signer.build_subject(name), [name])
    pem = signer.sign_csr(ca, csr, 'server_tls', timedelta(days=90), **kwargs)
    parsed = x509.load_pem_x509_certificate(pem.encode())
    record = Certificate.objects.create(
        ca=ca, common_name=name, certificate_pem=pem, serial_number=format(parsed.serial_number, 'x'),
        not_before=parsed.not_valid_before_utc, not_after=parsed.not_valid_after_utc,
        created_by=UserFactory(),
    )
    return record, parsed


def crl_urls(certificate):
    try:
        points = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []
    return [name.value for point in points for name in point.full_name]


def ocsp_urls(certificate):
    try:
        access = certificate.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in access if d.access_method == AuthorityInformationAccessOID.OCSP]


def fetch_crl(ca):
    response = Client().get(reverse('core:ca_crl', args=[ca.id]))
    assert response.status_code == 200 and response['Content-Type'] == 'application/pkix-crl'
    return x509.load_der_x509_crl(response.content)


# -----------------------------------------------------------------------------
# Where certificates point
# -----------------------------------------------------------------------------
def test_certificates_say_where_their_crl_is(ca):
    _, certificate = issue(ca)

    assert crl_urls(certificate) == [f'http://pki.example.com/ca/{ca.id}/crl/']
    extension = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints)
    assert extension.critical is False


def test_the_address_is_one_that_serves_the_crl(ca, client):
    _, certificate = issue(ca)
    path = crl_urls(certificate)[0].removeprefix('http://pki.example.com')

    assert client.get(path)['Content-Type'] == 'application/pkix-crl'


def test_an_intermediate_points_at_its_parents_crl(root, ca):
    certificate = x509.load_pem_x509_certificate(ca.certificate_pem.encode())

    assert crl_urls(certificate) == [f'http://pki.example.com/ca/{root.id}/crl/']
    assert crl_urls(x509.load_pem_x509_certificate(root.certificate_pem.encode())) == []


def test_ocsp_is_added_alongside(ca):
    _, certificate = issue(ca, ocsp_url='http://pki.example.com/ocsp/x/')

    assert ocsp_urls(certificate) == ['http://pki.example.com/ocsp/x/']
    assert crl_urls(certificate)


def test_an_intermediate_carries_its_parents_ocsp_address(root):
    root.ocsp_responder_url = 'http://pki.example.com/ocsp/root/'
    root.ocsp_certificate_pem = root.ocsp_private_key_pem_encrypted = 'set'
    root.save()

    child = make_ca('Child', parent=root)

    assert ocsp_urls(x509.load_pem_x509_certificate(child.certificate_pem.encode())) == [root.ocsp_responder_url]


def test_acme_certificates_point_there_too(ca, monkeypatch):
    from acme import validation
    monkeypatch.setattr(validation, 'check_http', lambda *args: None)
    acme_issuer = Issuer.objects.create(ca=ca, enabled=True)
    enrollment = EnrollmentKey.generate(
        issuer=acme_issuer, name='k', allowed_names=['*.example.com'], created_by=UserFactory(),
    )
    acme_client = AcmeClient(acme_issuer)
    acme_client.register(enrollment)

    leaf = acme_client.issue('web1.example.com')[0]

    assert crl_urls(leaf) == [f'http://pki.example.com/ca/{ca.id}/crl/']


@pytest.mark.parametrize('base,expected', [
    ('https://crl.example.net/pemly', 'https://crl.example.net/pemly/ca/{id}/crl/'),
    ('', None),
])
def test_the_address_can_be_moved_or_left_out(ca, settings, base, expected):
    settings.CRL_BASE_URL = base

    _, certificate = issue(ca)

    assert crl_urls(certificate) == ([expected.format(id=ca.id)] if expected else [])


# -----------------------------------------------------------------------------
# The list itself
# -----------------------------------------------------------------------------
def test_the_crl_names_its_signer_and_is_numbered(ca):
    first = fetch_crl(ca)
    issue(ca)[0].revoke()
    ca.refresh_crl(force=True)
    second = fetch_crl(ca)

    ca_certificate = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
    assert first.is_signature_valid(ca_certificate.public_key())
    numbers = [crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number for crl in (first, second)]
    assert numbers == [1, 2]
    signer_id = second.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    assert signer_id == ca_certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    assert len(first) == 0 and len(second) == 1


def test_a_cached_crl_keeps_its_number(ca):
    assert fetch_crl(ca).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 1
    assert fetch_crl(ca).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 1


def test_the_crl_gives_the_reason(ca):
    compromised, _ = issue(ca, 'a.example.com')
    replaced, _ = issue(ca, 'b.example.com')
    unexplained, _ = issue(ca, 'c.example.com')
    compromised.revoke('key_compromise')
    replaced.revoke('superseded')
    unexplained.revoke()
    ca.refresh_crl(force=True)

    reasons = {}
    for entry in fetch_crl(ca):
        try:
            reasons[format(entry.serial_number, 'x')] = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            reasons[format(entry.serial_number, 'x')] = None

    assert reasons == {
        compromised.serial_number: x509.ReasonFlags.key_compromise,
        replaced.serial_number: x509.ReasonFlags.superseded,
        unexplained.serial_number: None,
    }


@pytest.mark.skipif(shutil.which('openssl') is None, reason='needs the openssl command')
def test_openssl_refuses_a_revoked_certificate(root, ca, tmp_path):
    """The whole point: a client that checks revocation stops trusting the certificate."""
    good, good_certificate = issue(ca, 'good.example.com')
    bad, bad_certificate = issue(ca, 'bad.example.com')
    bad.revoke('key_compromise')
    ca.refresh_crl(force=True)

    (tmp_path / 'root.pem').write_text(root.certificate_pem)
    (tmp_path / 'intermediate.pem').write_text(ca.certificate_pem)
    (tmp_path / 'crl.pem').write_bytes(fetch_crl(ca).public_bytes(Encoding.PEM))
    (tmp_path / 'good.pem').write_bytes(good_certificate.public_bytes(Encoding.PEM))
    (tmp_path / 'bad.pem').write_bytes(bad_certificate.public_bytes(Encoding.PEM))

    def verify(name):
        return subprocess.run(
            ['openssl', 'verify', '-crl_check', '-CAfile', 'root.pem', '-untrusted', 'intermediate.pem',
             '-CRLfile', 'crl.pem', name],
            cwd=tmp_path, capture_output=True, text=True,
        )

    accepted, refused = verify('good.pem'), verify('bad.pem')
    assert accepted.returncode == 0, accepted.stderr
    assert refused.returncode != 0 and 'revoked' in (refused.stdout + refused.stderr).lower()
    assert good.status == CertificateStatus.ACTIVE


# -----------------------------------------------------------------------------
# Plain HTTP
# -----------------------------------------------------------------------------
@pytest.fixture
def https_only(settings):
    settings.SECURE_SSL_REDIRECT = True
    settings.ALLOWED_HOSTS = ['pki.example.com']
    return Client(headers={'Host': 'pki.example.com'})


def test_revocation_data_is_served_over_plain_http(https_only, ca):
    assert https_only.get(f'/ca/{ca.id}/crl/').status_code == 200
    assert https_only.get('/crl/').status_code == 200
    # Not a redirect: the responder answers, here with an OCSP error for a request that is not one
    assert https_only.post(f'/ocsp/{ca.id}/', b'x', content_type='application/ocsp-request').status_code != 301
    assert https_only.get(f'/ocsp/{ca.id}/AAAA').status_code != 301


@pytest.mark.parametrize('path', [
    '/', '/accounts/login/', '/ca/', '/ca/{id}/', '/ca/{id}/download/', '/ca/{id}/crl/extra', '/ca/{id}/export-key/',
    '/ca/not-an-id/crl/', '/crlx/', '/acme/{id}/directory', '/api/v1/certificates/', '/settings/',
])
def test_everything_else_still_redirects_to_https(https_only, ca, path):
    response = https_only.get(path.format(id=ca.id))

    assert response.status_code == 301 and response['Location'].startswith('https://pki.example.com/')
