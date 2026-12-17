"""Deleting a CA's AWS KMS key along with the CA."""

import pytest
from django.urls import reverse

from core.models import AuditLog, Certificate, CertificateAuthority
from core.signing import get_backend
from tests.factories import SuperAdminUserFactory
from tests.signing.test_key_backends import create_root

pytestmark = pytest.mark.django_db

OFFER = 'name="delete_key"'


@pytest.fixture
def admin(client):
    client.force_login(SuperAdminUserFactory())
    return client


def page(client, ca):
    return client.get(reverse('core:ca_delete', kwargs={'pk': ca.pk})).content.decode()


def delete(client, ca, **data):
    return client.post(
        reverse('core:ca_delete', kwargs={'pk': ca.pk}), {'confirm': ca.name, **data}, follow=True
    ).content.decode()


def test_key_is_scheduled_when_asked(admin, fake_kms):
    _, root = create_root(admin, 'aws_kms')
    assert OFFER in page(admin, root)
    response = delete(admin, root, delete_key='on')
    assert 'January 31, 2030' in response
    assert fake_kms.scheduled == {root.key_reference: 30}
    assert not CertificateAuthority.objects.exists()
    details = AuditLog.objects.get(action=AuditLog.Action.CA_DELETED).details
    assert details['key_reference'] == root.key_reference
    assert details['key_deletion_date'].startswith('2030-01-31')


def test_key_is_kept_by_default(admin, fake_kms):
    _, root = create_root(admin, 'aws_kms')
    delete(admin, root)
    assert not CertificateAuthority.objects.exists()
    assert fake_kms.scheduled == {}
    assert 'key_deletion_date' not in AuditLog.objects.get(action=AuditLog.Action.CA_DELETED).details


def test_nothing_is_deleted_if_aws_refuses(admin, fake_kms):
    _, root = create_root(admin, 'aws_kms')
    admin.post(reverse('core:certificate_create'), {
        'signing_ca': root.pk, 'certificate_type': 'server_tls', 'generation_method': 'generate',
        'common_name': 'www.example.com', 'key_algorithm': 'ecdsa', 'key_size': 256, 'validity_days': 90,
    })
    fake_kms.error = 'AccessDeniedException'
    response = delete(admin, root, delete_key='on')
    assert 'nothing was deleted' in response and 'AccessDeniedException' in response
    assert CertificateAuthority.objects.filter(pk=root.pk).exists()
    assert Certificate.objects.filter(ca=root).count() == 1
    assert not AuditLog.objects.filter(action=AuditLog.Action.CA_DELETED).exists()


def test_the_name_must_still_be_confirmed(admin, fake_kms):
    _, root = create_root(admin, 'aws_kms')
    delete(admin, root, confirm='wrong', delete_key='on')
    assert CertificateAuthority.objects.exists() and fake_kms.scheduled == {}


class TestNotOffered:
    def refuses(self, client, kms, ca):
        assert OFFER not in page(client, ca)
        assert 'cannot be deleted from Pemly' in delete(client, ca, delete_key='on')
        assert CertificateAuthority.objects.filter(pk=ca.pk).exists()
        assert kms.scheduled == {}

    def test_for_a_key_pemly_was_given(self, admin, fake_kms):
        reference = get_backend('aws_kms').create_key('existing', 'ecdsa', 256)
        _, root = create_root(admin, 'aws_kms', key_reference=reference)
        self.refuses(admin, fake_kms, root)

    def test_while_another_ca_uses_the_key(self, admin, fake_kms):
        _, root = create_root(admin, 'aws_kms')
        create_root(admin, 'aws_kms', key_reference=root.key_reference, name='Second')
        self.refuses(admin, fake_kms, root)

    def test_for_database_keys(self, admin, fake_kms):
        self.refuses(admin, fake_kms, create_root(admin)[1])

    def test_for_an_hsm(self, admin, fake_kms, hsm):
        self.refuses(admin, fake_kms, create_root(admin, 'pkcs11')[1])

    def test_when_kms_is_turned_off(self, admin, fake_kms, settings):
        _, root = create_root(admin, 'aws_kms')
        settings.AWS_KMS_REGION = ''
        self.refuses(admin, fake_kms, root)
