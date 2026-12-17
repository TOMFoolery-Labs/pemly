"""What ends up in issued certificates and in the files people download."""

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from django.urls import reverse

from core.models import AuditLog, Certificate, CertificateAuthority
from tests.factories import AuditorUserFactory, CertificateRequesterUserFactory, SuperAdminUserFactory

pytestmark = pytest.mark.django_db

SUBJECT = {
    'organization': 'Example Org', 'organizational_unit': 'IT',
    'country': 'US', 'state': 'Minnesota', 'locality': 'Minneapolis',
    'key_algorithm': 'ecdsa', 'key_size': 256,
}


@pytest.fixture
def admin(client):
    client.force_login(SuperAdminUserFactory())
    return client


@pytest.fixture
def root(admin):
    admin.post(reverse('core:ca_setup'), {
        'name': 'Root', 'common_name': 'Root', **SUBJECT, 'validity_years': 10,
    })
    return CertificateAuthority.objects.get(name='Root')


@pytest.fixture
def issuing(admin, root):
    """An issuing CA two levels below the root."""
    parent = root
    for name, path_length in (('Policy', 1), ('Issuing', 0)):
        admin.post(reverse('core:intermediate_create', kwargs={'pk': parent.pk}), {
            'name': name, 'common_name': name, **SUBJECT, 'validity_years': 5, 'path_length': path_length,
        })
        parent = CertificateAuthority.objects.get(name=name)
    return parent


def issue(client, ca, **extra):
    response = client.post(reverse('api:certificate-list'), {
        'ca': str(ca.pk), 'common_name': 'www.example.com', 'type': 'server_tls',
        'key_algorithm': 'ecdsa', 'key_size': 256, **extra,
    }, content_type='application/json')
    assert response.status_code == 201, response.content
    return Certificate.objects.get(pk=response.json()['id'])


def names(pem):
    if isinstance(pem, str):
        pem = pem.encode()
    return [
        cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        for cert in x509.load_pem_x509_certificates(pem)
    ]


def emails(certificate):
    cert = x509.load_pem_x509_certificate(certificate.certificate_pem.encode())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return san.get_values_for_type(x509.RFC822Name)


def test_api_chain_has_the_intermediates_but_not_the_root(admin, issuing):
    url = reverse('api:certificate-download', kwargs={'pk': issue(admin, issuing).pk})
    response = admin.get(url, {'output_format': 'chain'})
    assert response.status_code == 200
    assert names(response.json()['chain']) == ['www.example.com', 'Issuing', 'Policy']


def test_api_chain_directly_under_the_root(admin, root):
    url = reverse('api:certificate-download', kwargs={'pk': issue(admin, root).pk})
    assert names(admin.get(url, {'output_format': 'chain'}).json()['chain']) == ['www.example.com']


@pytest.mark.parametrize('bundle', ['bundle-nginx', 'bundle-apache', 'bundle-pem'])
def test_web_server_bundles(admin, issuing, bundle):
    response = admin.get(reverse('core:certificate_download', kwargs={
        'pk': issue(admin, issuing).pk, 'file_type': bundle,
    }))
    assert response.status_code == 200
    assert names(response.content) == ['www.example.com', 'Issuing', 'Policy']
    assert (b'PRIVATE KEY' in response.content) is (bundle == 'bundle-pem')


PASSWORD = 'correct horse battery'


def download_pkcs12(client, certificate, password=PASSWORD, confirm=None, encryption='modern'):
    return client.post(reverse('core:certificate_pkcs12', kwargs={'pk': certificate.pk}), {
        'password': password, 'confirm_password': password if confirm is None else confirm,
        'encryption': encryption,
    })


# Object identifiers of the key encryption inside the file
PBES2, SHA1_3DES = (bytes.fromhex(oid) for oid in ('06092a864886f70d01050d', '060a2a864886f70d010c0103'))


@pytest.mark.parametrize('encryption,used,unused', [
    ('modern', PBES2, SHA1_3DES), ('compatible', SHA1_3DES, PBES2),
])
def test_pkcs12_is_encrypted_and_has_the_whole_chain(admin, issuing, encryption, used, unused):
    certificate = issue(admin, issuing)
    response = download_pkcs12(admin, certificate, encryption=encryption)
    assert response['Content-Type'] == 'application/x-pkcs12'
    assert used in response.content and unused not in response.content

    key, cert, chain = pkcs12.load_key_and_certificates(response.content, PASSWORD.encode())
    assert key.public_key() == cert.public_key()
    assert cert.serial_number == int(certificate.serial_number, 16)
    found = {c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value for c in chain}
    assert found == {'Issuing', 'Policy', 'Root'}
    for wrong in (None, b'', b'wrong password'):
        with pytest.raises(ValueError):
            pkcs12.load_key_and_certificates(response.content, wrong)


@pytest.mark.parametrize('change', [
    {'password': ''}, {'password': 'too short'}, {'confirm': 'something different'},
    {'password': 'pässwörd-with-accents'}, {'encryption': 'none'},
])
def test_pkcs12_needs_a_good_password(admin, root, change):
    certificate = issue(admin, root)
    response = download_pkcs12(admin, certificate, **change)
    assert response['Content-Type'].startswith('text/html')
    assert b'form-error' in response.content
    assert not AuditLog.objects.filter(action=AuditLog.Action.CERT_DOWNLOADED).exists()


def test_pkcs12_link_asks_for_a_password_first(admin, root):
    certificate = issue(admin, root)
    url = reverse('core:certificate_pkcs12', kwargs={'pk': certificate.pk})
    detail = admin.get(reverse('core:certificate_detail', kwargs={'pk': certificate.pk}))
    assert url in detail.content.decode()
    assert admin.get(url)['Content-Type'].startswith('text/html')


def test_pkcs12_download_is_logged_without_the_password(admin, root):
    download_pkcs12(admin, issue(admin, root))
    entry = AuditLog.objects.get(action=AuditLog.Action.CERT_DOWNLOADED)
    assert entry.details == {'file_type': 'bundle-pkcs12', 'encryption': 'modern'}


def test_pkcs12_is_refused_to_those_who_may_not_have_the_key(admin, root, client):
    certificate = issue(admin, root)
    client.force_login(AuditorUserFactory())
    assert download_pkcs12(client, certificate).status_code == 302
    client.force_login(CertificateRequesterUserFactory())
    assert download_pkcs12(client, certificate).status_code == 404
    client.logout()
    assert '/login/' in download_pkcs12(client, certificate).url
    assert not AuditLog.objects.filter(action=AuditLog.Action.CERT_DOWNLOADED).exists()


def test_api_puts_email_addresses_in_the_certificate(admin, root):
    certificate = issue(
        admin, root, type='email_protection', san_email_addresses=['jane@example.com']
    )
    assert emails(certificate) == ['jane@example.com']
    assert certificate.san_email_addresses == ['jane@example.com']


def test_api_refuses_an_invalid_email_address(admin, root):
    response = admin.post(reverse('api:certificate-list'), {
        'ca': str(root.pk), 'common_name': 'Jane', 'type': 'email_protection',
        'san_email_addresses': ['not an address'],
    }, content_type='application/json')
    assert response.status_code == 400
    assert not Certificate.objects.exists()


def test_renewing_keeps_email_addresses(admin, root):
    old = issue(admin, root, type='email_protection', san_email_addresses=['jane@example.com'])
    url = reverse('core:certificate_renew', kwargs={'pk': old.pk})
    form = admin.get(url).context['form']
    data = {name: form[name].value() or '' for name in form.fields}
    admin.post(url, data)
    assert emails(Certificate.objects.get(renewed_from=old)) == ['jane@example.com']
