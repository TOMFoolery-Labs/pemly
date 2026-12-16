"""CA keys in the database, an HSM and AWS KMS, driven through the real views."""

import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import StringIO

import pytest
from cryptography import x509
from django.core.management import call_command
from django.urls import reverse

from core.issuance import issue_certificate_from_csr
from core.models import AppSettings, AuditLog, Certificate, CertificateAuthority
from core.services.backup import BackupService
from core.signing import SigningError, backend_choices, get_backend, issuer, provision_ca_key
from core.signing.base import signing_hash
from tests.factories import SuperAdminUserFactory

pytestmark = pytest.mark.django_db

SUBJECT = {
    'organization': 'Example Org', 'organizational_unit': 'IT',
    'country': 'US', 'state': 'Minnesota', 'locality': 'Minneapolis',
}


@pytest.fixture
def admin(client):
    user = SuperAdminUserFactory()
    client.force_login(user)
    return client


def load(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def create_root(client, backend='database', algorithm='rsa', size=2048, **extra):
    response = client.post(reverse('core:ca_setup'), {
        'name': 'Root', 'common_name': 'Example Root', **SUBJECT,
        'key_algorithm': algorithm, 'key_size': size, 'validity_years': 10,
        'key_backend': backend, **extra,
    }, follow=True)
    return response, CertificateAuthority.objects.filter(name='Root').first()


def page_messages(response):
    return ' '.join(str(m) for m in response.context['messages'])


@pytest.mark.parametrize('algorithm,size', [('rsa', 2048), ('rsa', 4096), ('ecdsa', 256), ('ecdsa', 384)])
def test_full_lifecycle(admin, key_backend, algorithm, size):
    """Root, intermediate, issued certificate, CRL and OCSP signer, for every store."""
    response, root = create_root(admin, key_backend, algorithm, size)
    assert root is not None, page_messages(response)
    root_cert = load(root.certificate_pem)
    root_cert.verify_directly_issued_by(root_cert)
    assert (root.key_backend, root.key_algorithm, root.key_size) == (key_backend, algorithm, size)
    assert root.can_sign

    if key_backend == 'database':
        assert root.private_key_pem_encrypted and not root.key_reference
    else:
        assert root.key_reference and not root.private_key_pem_encrypted
    assert AuditLog.objects.get(resource_id=str(root.id)).details['key_backend'] == key_backend

    response = admin.post(reverse('core:intermediate_create', kwargs={'pk': root.pk}), {
        'name': 'Intermediate', 'common_name': 'Example Intermediate', **SUBJECT,
        'key_algorithm': algorithm, 'key_size': size, 'validity_years': 5, 'path_length': 0,
        'key_backend': key_backend,
    }, follow=True)
    intermediate = CertificateAuthority.objects.filter(name='Intermediate').first()
    assert intermediate is not None, page_messages(response)
    load(intermediate.certificate_pem).verify_directly_issued_by(root_cert)

    response = admin.post(reverse('core:certificate_create'), {
        'signing_ca': intermediate.pk, 'certificate_type': 'server_tls', 'generation_method': 'generate',
        'common_name': 'www.example.com', 'san_dns_names': 'example.com', 'san_ip_addresses': '10.0.0.1',
        'key_algorithm': 'rsa', 'key_size': 2048, 'validity_days': 90,
    }, follow=True)
    certificate = Certificate.objects.filter(common_name='www.example.com').first()
    assert certificate is not None, page_messages(response)
    load(certificate.certificate_pem).verify_directly_issued_by(load(intermediate.certificate_pem))

    certificate.revoke()
    intermediate.refresh_crl(force=True)
    crl = x509.load_der_x509_crl(bytes(intermediate.crl_der))
    assert crl.is_signature_valid(load(intermediate.certificate_pem).public_key())
    assert crl.get_revoked_certificate_by_serial_number(int(certificate.serial_number, 16))

    admin.post(reverse('core:ca_ocsp_generate', kwargs={'pk': intermediate.pk}))
    intermediate.refresh_from_db()
    load(intermediate.ocsp_certificate_pem).verify_directly_issued_by(load(intermediate.certificate_pem))


def test_approved_requests_are_signed(admin, key_backend):
    _, root = create_root(admin, key_backend)
    key = issuer.generate_private_key('ecdsa', 256)
    csr = issuer.create_csr(key, issuer.build_subject('req.example.com'), ['req.example.com'])
    result = issue_certificate_from_csr(root, csr, 'client_auth', 30)
    load(result['certificate']).verify_directly_issued_by(load(root.certificate_pem))


@pytest.mark.parametrize('reuse_key', ['true', 'false'])
def test_renewal(admin, key_backend, reuse_key):
    create_root(admin, key_backend)
    ca = CertificateAuthority.objects.get()
    fields = {
        'signing_ca': ca.pk, 'certificate_type': 'server_tls', 'generation_method': 'generate',
        'common_name': 'www.example.com', 'key_algorithm': 'rsa', 'key_size': 2048, 'validity_days': 90,
    }
    admin.post(reverse('core:certificate_create'), fields)
    old = Certificate.objects.get()
    admin.post(
        reverse('core:certificate_renew', kwargs={'pk': old.pk}), {**fields, 'reuse_key': reuse_key}
    )
    new = Certificate.objects.get(renewed_from=old)
    load(new.certificate_pem).verify_directly_issued_by(load(ca.certificate_pem))
    same_key = load(new.certificate_pem).public_key() == load(old.certificate_pem).public_key()
    assert same_key is (reuse_key == 'true')
    assert new.get_private_key()


def test_web_certificate_command(admin, key_backend, tmp_path):
    create_root(admin, key_backend)
    call_command('issue_web_cert', domain='pki.example.com', cert_dir=str(tmp_path), stdout=StringIO())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Raises if the key does not belong to the certificate.
    context.load_cert_chain(tmp_path / 'tls.crt', tmp_path / 'tls.key')


def test_backup_restores_the_key_reference_and_ignores_old_settings(admin, fake_kms):
    _, root = create_root(admin, 'aws_kms')
    AppSettings.get()
    backup = BackupService.parse_backup(BackupService.create_backup('password'), 'password')
    # As written by a version that still had CFSSL.
    backup['data']['app_settings'][0]['fields'].update(cfssl_host='localhost', cfssl_port=8888)

    BackupService.restore_backup(backup, mode='replace')

    restored = CertificateAuthority.objects.get(pk=root.pk)
    assert (restored.key_backend, restored.key_reference) == ('aws_kms', root.key_reference)
    restored.refresh_crl(force=True)


def test_external_csr_for_offline_signing(admin, key_backend):
    """The pending CA must be able to sign once its certificate comes back."""
    _, root = create_root(admin, key_backend)
    response = admin.post(reverse('core:intermediate_create_csr', kwargs={'pk': root.pk}), {
        'name': 'Pending', 'common_name': 'Pending CA', **SUBJECT,
        'key_algorithm': 'ecdsa', 'key_size': 256, 'validity_years': 5, 'path_length': 0,
        'key_backend': key_backend,
    })
    csr = response.content.decode()
    signed = issuer.sign_intermediate(root, csr, 0, timedelta(days=365))
    pending = CertificateAuthority.objects.get(name='Pending')
    admin.post(reverse('core:intermediate_import_cert', kwargs={'pk': pending.pk}), {'certificate_pem': signed})
    pending.refresh_from_db()
    assert pending.can_sign
    pending.refresh_crl(force=True)


class TestExternalKeys:
    @pytest.fixture(params=['pkcs11', 'aws_kms'])
    def backend(self, request):
        request.getfixturevalue('hsm' if request.param == 'pkcs11' else 'fake_kms')
        return request.param

    def test_existing_key_keeps_its_own_type(self, admin, backend):
        reference = get_backend(backend).create_key('existing', 'ecdsa', 384)
        _, root = create_root(admin, backend, 'rsa', 2048, key_reference=reference)
        assert (root.key_reference, root.key_algorithm, root.key_size) == (reference, 'ecdsa', 384)

    def test_key_cannot_be_exported_or_air_gapped(self, admin, backend):
        _, root = create_root(admin, backend)
        response = admin.get(reverse('core:ca_export_key', kwargs={'pk': root.pk}))
        assert response.status_code == 302
        admin.post(reverse('core:ca_remove_key', kwargs={'pk': root.pk}), {'confirm': root.name})
        root.refresh_from_db()
        assert root.can_sign
        with pytest.raises(ValueError):
            root.remove_private_key(root.created_by)
        with pytest.raises(SigningError, match='cannot be exported'):
            root.signing_key().private_bytes(None, None, None)

        page = admin.get(reverse('core:ca_detail', kwargs={'pk': root.pk})).content.decode()
        assert root.key_reference in page
        assert 'Export Private Key' not in page

    def test_a_reference_to_the_wrong_key_is_caught(self, admin, backend):
        _, root = create_root(admin, backend)
        root.key_reference = get_backend(backend).create_key('other', 'rsa', 2048)
        with pytest.raises(SigningError, match='does not match the CA'):
            root.refresh_crl(force=True)

    def test_missing_key_is_reported(self, admin, backend, fake_kms):
        if backend == 'aws_kms':
            fake_kms.error = 'NotFoundException'
        with pytest.raises(SigningError):
            provision_ca_key('rsa', 2048, 'x', backend, 'ab' * 16)

    def test_losing_the_store_stops_signing_but_not_the_site(self, admin, backend, settings):
        _, root = create_root(admin, backend)
        settings.PKCS11_MODULE = settings.AWS_KMS_REGION = ''
        with pytest.raises(SigningError, match='not configured'):
            root.signing_key()
        assert admin.get(reverse('core:ca_detail', kwargs={'pk': root.pk})).status_code == 200


class TestHsm:
    def test_generated_keys_are_not_extractable(self, hsm):
        from pkcs11 import Attribute, ObjectClass

        backend = get_backend('pkcs11')
        reference = backend.create_key('attributes', 'rsa', 2048)
        with backend._session() as session:
            key = session.get_key(object_class=ObjectClass.PRIVATE_KEY, id=bytes.fromhex(reference))
            assert key[Attribute.SENSITIVE] is True
            assert key[Attribute.EXTRACTABLE] is False
            assert key[Attribute.DECRYPT] is False

    def test_concurrent_signing(self, hsm):
        """gunicorn runs several threads per worker, and they share one HSM login."""
        key = provision_ca_key('ecdsa', 256, 'threads', 'pkcs11').private_key
        subject = issuer.build_subject('threads')
        with ThreadPoolExecutor(8) as pool:
            csrs = list(pool.map(lambda _: issuer.create_csr(key, subject), range(40)))
        assert all(x509.load_pem_x509_csr(csr.encode()).is_signature_valid for csr in csrs)

    def test_wrong_pin_is_reported_without_leaking_it(self, hsm, settings):
        settings.PKCS11_PIN = '99887766'
        with pytest.raises(SigningError) as error:
            get_backend('pkcs11').check()
        assert '99887766' not in str(error.value)

    def test_pin_can_come_from_a_file(self, hsm, settings, tmp_path):
        (tmp_path / 'pin').write_text('1234\n')
        settings.PKCS11_PIN = 'ignored'
        settings.PKCS11_PIN_FILE = str(tmp_path / 'pin')
        get_backend('pkcs11').check()


class TestKms:
    def test_alias_is_pinned_to_the_key_behind_it(self, fake_kms):
        arn = fake_kms.add_key('rsa', 2048)
        fake_kms.aliases[fake_kms.ALIAS] = arn
        assert provision_ca_key('rsa', 4096, 'x', 'aws_kms', fake_kms.ALIAS).reference == arn

    def test_encryption_keys_are_refused(self, fake_kms):
        arn = fake_kms.add_key('rsa', 2048)
        fake_kms.usage = 'ENCRYPT_DECRYPT'
        with pytest.raises(SigningError, match='not a signing key'):
            provision_ca_key('rsa', 2048, 'x', 'aws_kms', arn)


class TestConfiguration:
    def test_only_the_database_is_offered_by_default(self, admin):
        assert [value for value, _ in backend_choices()] == ['database']
        assert 'id_key_backend' not in admin.get(reverse('core:ca_setup')).content.decode()

    def test_configured_stores_are_offered(self, admin, fake_kms):
        assert 'AWS KMS' in admin.get(reverse('core:ca_setup')).content.decode()

    def test_an_unconfigured_store_is_refused(self, admin):
        _, root = create_root(admin, 'aws_kms')
        assert root is None

    def test_settings_page_shows_an_unreachable_store(self, admin, fake_kms):
        assert 'Connected' in admin.get(reverse('core:settings')).content.decode()
        fake_kms.error = 'AccessDeniedException'
        page = admin.get(reverse('core:settings')).content.decode()
        assert 'Unavailable' in page and 'AccessDeniedException' in page


def test_crl_hash_matches_the_key():
    for spec, name in {('ecdsa', 256): 'sha256', ('ecdsa', 384): 'sha384', ('ecdsa', 521): 'sha512'}.items():
        assert signing_hash(issuer.generate_private_key(*spec).public_key()).name == name
