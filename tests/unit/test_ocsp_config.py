"""The OCSP page says plainly whether certificates will carry an OCSP address."""

import pytest
from django.test import Client
from django.urls import reverse

from core.models import AuditLog
from tests.acme.conftest import make_ca
from tests.factories import AdministratorUserFactory
from tests.unit.test_revocation import issue, ocsp_urls

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin():
    browser = Client(headers={'Host': 'pki.example.com'})
    browser.force_login(AdministratorUserFactory())
    return browser


@pytest.fixture
def ca(settings):
    settings.ALLOWED_HOSTS = ['pki.example.com']
    return make_ca('Issuing CA', parent=make_ca('Root'))


def page(admin, ca):
    return admin.get(reverse('core:ca_ocsp_config', args=[ca.pk])).content.decode()


def generate(admin, ca):
    response = admin.post(reverse('core:ca_ocsp_generate', args=[ca.pk]), follow=True)
    ca.refresh_from_db()
    return ' '.join(str(message) for message in response.context['messages'])


def save(admin, ca, url):
    response = admin.post(reverse('core:ca_ocsp_config', args=[ca.pk]), {'ocsp_responder_url': url}, follow=True)
    ca.refresh_from_db()
    return ' '.join(str(message) for message in response.context['messages'])


def test_an_empty_address_cannot_be_mistaken_for_a_set_one(admin, ca):
    html = page(admin, ca)

    assert 'No address is set, so certificates issued by this CA carry no OCSP address' in html
    assert 'placeholder=' not in html.split('id="id_ocsp_responder_url"')[1].split('>')[0]
    assert 'ocsp.example.com' not in html


def test_generating_the_certificate_turns_ocsp_on(admin, ca):
    message = generate(admin, ca)

    address = f'http://pki.example.com/ocsp/{ca.pk}/'
    assert ca.ocsp_responder_url == address and address in message
    assert 'Certificates issued by this CA carry this OCSP address' in page(admin, ca)
    assert ocsp_urls(issue(ca, ocsp_url=ca.ocsp_responder_url)[1]) == [address]
    assert AuditLog.objects.filter(details__ocsp_responder_url=address).exists()


def test_an_address_someone_chose_is_kept(admin, ca):
    save(admin, ca, 'http://ocsp.corp.example.com/ca1/')

    generate(admin, ca)
    generate(admin, ca)

    assert ca.ocsp_responder_url == 'http://ocsp.corp.example.com/ca1/'


def test_saving_says_what_certificates_will_carry(admin, ca):
    assert 'will not carry the address until you generate' in save(admin, ca, 'http://pki.example.com/ocsp/x/')
    assert 'An address is saved, but certificates will not carry it' in page(admin, ca)

    generate(admin, ca)
    assert 'from now on carry that OCSP address' in save(admin, ca, 'http://pki.example.com/ocsp/y/')
    assert 'carry no OCSP address' in save(admin, ca, '')
    assert 'No address is set' in page(admin, ca)
