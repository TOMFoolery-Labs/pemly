"""What ends up in issued certificates and in the files people download."""

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from django.urls import reverse

from core.models import Certificate, CertificateAuthority
from tests.factories import SuperAdminUserFactory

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


def test_pkcs12_bundle_includes_the_intermediates(admin, issuing):
    certificate = issue(admin, issuing)
    response = admin.get(reverse('core:certificate_download', kwargs={
        'pk': certificate.pk, 'file_type': 'bundle-pkcs12',
    }))
    assert response.status_code == 200
    _, cert, chain = pkcs12.load_key_and_certificates(response.content, None)
    assert cert.serial_number == int(certificate.serial_number, 16)
    found = {c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value for c in chain}
    assert found == {'Issuing', 'Policy', 'Root'}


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
