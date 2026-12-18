"""The page where administrators manage ACME."""

import re
import secrets

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from django.test import Client
from django.urls import reverse

from acme import jose
from acme.models import Account, EnrollmentKey, Issuer, Order
from core.models import AuditLog, Certificate
from core.services.backup import BackupService
from tests.acme.conftest import AcmeClient
from tests.factories import (
    AdministratorUserFactory,
    AuditorUserFactory,
    CertificateManagerUserFactory,
    CertificateRequesterUserFactory,
    SuperAdminUserFactory,
)

pytestmark = pytest.mark.django_db
MANAGE = reverse('acme:manage')
KEY = {'name': 'Web servers', 'allowed_names': '*.corp.example.com\nWWW.example.com.\n'}


@pytest.fixture
def admin():
    browser = Client()
    browser.force_login(AdministratorUserFactory(username='pat'))
    return browser


def turn_on(browser, ca, **fields):
    return browser.post(reverse('acme:issuer-update', args=[ca.id]), {'enabled': 'on', 'validity_days': 90, **fields}, follow=True)


def create_key(browser, ca, **fields):
    issuer = Issuer.objects.get(ca=ca)
    return browser.post(reverse('acme:key-create'), {**KEY, 'issuer': issuer.pk, **fields})


def shown(response, field):
    return re.search(rf'id="{field}" value="([^"]+)"', response.content.decode()).group(1)


def page_messages(response):
    return ' '.join(str(message) for message in response.context['messages'])


# -----------------------------------------------------------------------------
# Who
# -----------------------------------------------------------------------------
@pytest.mark.parametrize('factory,allowed', [
    (SuperAdminUserFactory, True), (AdministratorUserFactory, True), (CertificateManagerUserFactory, False),
    (CertificateRequesterUserFactory, False), (AuditorUserFactory, False),
])
def test_only_administrators_manage_acme(factory, allowed, ca):
    browser = Client()
    browser.force_login(factory())

    assert (browser.get(MANAGE).status_code == 200) is allowed
    assert ('href="/acme/"' in browser.get(reverse('core:dashboard')).content.decode()) is allowed
    assert browser.post(reverse('acme:issuer-update', args=[ca.id]), {'enabled': 'on', 'validity_days': 90}).status_code == (302 if allowed else 403)
    assert Issuer.objects.filter(enabled=True).exists() is allowed
    assert (browser.get(reverse('acme:key-create')).status_code != 403) is allowed


def test_visitors_are_sent_to_log_in(ca):
    response = Client().post(reverse('acme:issuer-update', args=[ca.id]), {'enabled': 'on', 'validity_days': 90})

    assert response.status_code == 302 and '/accounts/login/' in response['Location']
    assert not Issuer.objects.exists()


# -----------------------------------------------------------------------------
# From nothing to a certificate
# -----------------------------------------------------------------------------
def test_an_administrator_sets_it_up_and_a_client_gets_a_certificate(admin, ca, checks):
    assert 'Turn ACME on' in admin.get(MANAGE).content.decode()
    assert AcmeClient(Issuer(ca=ca)).http.get(reverse('acme:directory', args=[ca.id])).status_code == 404

    assert 'ACME is on' in page_messages(turn_on(admin, ca, validity_days=30))
    created = create_key(admin, ca)
    assert created.status_code == 200

    # What the page shows is all that a client needs
    directory, key_id, secret = (shown(created, field) for field in ('acme-directory', 'acme-key-id', 'acme-secret'))
    assert directory == f'http://testserver/acme/{ca.id}/directory'
    key = EnrollmentKey.objects.get(key_id=key_id)
    assert key.allowed_names == ['*.corp.example.com', 'www.example.com']
    assert f'--eab-hmac-key {secret}' in created.content.decode()
    assert '-d server.corp.example.com' in created.content.decode()

    client = AcmeClient(key.issuer)
    assert client.register((key, secret)).status_code == 201
    leaf = client.issue('web1.corp.example.com')[0]
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days == 30

    page = admin.get(MANAGE).content.decode()
    assert secret not in page
    assert 'Web servers' in page and '*.corp.example.com' in page
    assert Certificate.objects.get().created_by.username == 'pat'
    actions = set(AuditLog.objects.values_list('action', flat=True))
    assert {'acme_settings_changed', 'acme_key_created', 'acme_account_created', 'cert_issued'} <= actions
    assert secret not in str(list(AuditLog.objects.values_list('details', flat=True)))


def test_keys_can_be_passed_on_a_command_line(issuer, owner, monkeypatch):
    """certbot reads a value that starts with a dash as an option, and stops."""
    real = secrets.token_urlsafe
    # The secret is made first, then the key ID
    tokens = iter(['-6abc', '_x', real(32).lstrip('-_') + 'A', '-kid', 'Kid12345'])
    monkeypatch.setattr(secrets, 'token_urlsafe', lambda size: next(tokens))

    key, secret = EnrollmentKey.generate(issuer=issuer, name='k', allowed_names=['a.example.com'], created_by=owner)

    assert key.key_id == 'Kid12345'
    assert secret[0].isalnum() and len(secret) > 40


def test_the_secret_is_not_stored_readably(admin, ca):
    turn_on(admin, ca)
    secret = shown(create_key(admin, ca), 'acme-secret')

    key = EnrollmentKey.objects.get()
    assert secret not in key.secret_encrypted
    assert key.get_secret() == secret


# -----------------------------------------------------------------------------
# Settings
# -----------------------------------------------------------------------------
def test_turning_it_off_stops_clients(admin, registered, ca):
    registered.issue('web1.corp.example.com')

    admin.post(reverse('acme:issuer-update', args=[ca.id]), {'validity_days': 90})

    assert registered.order('web1.corp.example.com').status_code == 404
    entry = AuditLog.objects.get(action=AuditLog.Action.ACME_SETTINGS_CHANGED)
    assert entry.details['before']['enabled'] is True and entry.details['after']['enabled'] is False


@pytest.mark.parametrize('days', ['0', '399', '-5', 'ninety', ''])
def test_unreasonable_lifetimes_are_refused(admin, ca, days):
    response = turn_on(admin, ca, validity_days=days)

    assert 'valid for 1 to 398 days' in page_messages(response)
    assert not Issuer.objects.exists()


def test_a_ca_that_cannot_sign_cannot_be_turned_on(admin, ca):
    ca.private_key_pem_encrypted = ''
    ca.save()

    assert 'cannot sign' in page_messages(turn_on(admin, ca))
    assert not Issuer.objects.filter(enabled=True).exists()


def test_a_root_comes_with_a_warning(admin, root, ca):
    page = admin.get(MANAGE).content.decode()

    assert page.count('This is a root.') == 1


def test_saving_without_a_change_is_not_audited(admin, ca):
    turn_on(admin, ca)
    turn_on(admin, ca)

    assert AuditLog.objects.filter(action=AuditLog.Action.ACME_SETTINGS_CHANGED).count() == 1


# -----------------------------------------------------------------------------
# Keys and clients
# -----------------------------------------------------------------------------
@pytest.mark.parametrize('names,message', [
    ('', 'required'),
    ('   \n ', 'required'),
    ('intranet', 'not a full DNS name'),
    ('*.corp.example.com\nhttps://x.example.com', 'not a full DNS name'),
    ('*', 'not a full DNS name'),
    ('10.0.0.5', 'IP address'),
])
def test_bad_allowed_names_are_refused(admin, ca, names, message):
    turn_on(admin, ca)

    response = create_key(admin, ca, allowed_names=names)

    assert message in response.content.decode()
    assert not EnrollmentKey.objects.exists()


def test_a_key_needs_a_ca_with_acme_on(admin, ca):
    response = admin.get(reverse('acme:key-create'), follow=True)

    assert 'Turn ACME on for a certificate authority first' in page_messages(response)
    Issuer.objects.create(ca=ca, enabled=False)
    assert create_key(admin, ca).status_code == 200  # the form again, with an error
    assert not EnrollmentKey.objects.exists()


def test_a_key_can_be_made_to_expire(admin, ca):
    turn_on(admin, ca)
    create_key(admin, ca, expires_in_days=30)

    key = EnrollmentKey.objects.get()
    assert key.usable and 29 <= (key.expires_at - key.created_at).days <= 30


def test_revoking_a_key_stops_its_clients(admin, registered, enrollment):
    registered.issue('web1.corp.example.com')

    response = admin.post(reverse('acme:key-revoke', args=[enrollment[0].id]), follow=True)

    assert 'stay valid until you revoke them' in page_messages(response)
    assert registered.order('web1.corp.example.com').status_code == 403
    assert AuditLog.objects.get(action=AuditLog.Action.ACME_KEY_REVOKED).details == {'clients': 1}
    assert 'Revoked' in admin.get(MANAGE).content.decode()
    assert Certificate.objects.get().status == 'active'


def test_revoking_one_client_leaves_the_others(admin, registered, enrollment, issuer):
    other = AcmeClient(issuer)
    other.register(enrollment)

    first = Account.objects.get(thumbprint=jose.thumbprint(registered.jwk))
    admin.post(reverse('acme:client-revoke', args=[first.id]))

    assert registered.order('web1.corp.example.com').status_code == 403
    assert other.order('web1.corp.example.com').status_code == 201
    assert AuditLog.objects.get(action=AuditLog.Action.ACME_ACCOUNT_DEACTIVATED).details['by'] == 'an administrator'


def test_the_page_lists_clients(admin, registered):
    registered.issue('web1.corp.example.com')
    registered.issue('web2.corp.example.com')

    page = admin.get(MANAGE).content.decode()

    assert 'Web servers' in page and '127.0.0.1' in page
    assert not Account.objects.exclude(status='valid').exists()


# -----------------------------------------------------------------------------
# Backups
# -----------------------------------------------------------------------------
def restore(archive, mode):
    return BackupService.restore_backup(BackupService.parse_backup(archive, 'pw'), mode=mode)


def test_clients_carry_on_after_a_backup_is_restored(registered, enrollment):
    first = registered.issue('web1.corp.example.com')[0]
    archive = BackupService.create_backup(password='pw')
    registered.order('web2.corp.example.com')  # after the backup, and never finished

    summary = restore(archive, 'replace')

    assert summary['acme'] == {'created': 4, 'skipped': 0}  # the CA's settings, key, client and its order
    assert Order.objects.count() == 1
    # Same account, same enrollment key, and it still owns its certificate
    assert len(registered.issue('web1.corp.example.com')) == 2
    assert Certificate.objects.order_by('created_at').last().renewed_from is not None
    encoded = jose.b64encode(first.public_bytes(Encoding.DER))
    assert registered.post(registered.url('revoke-cert'), {'certificate': encoded}).status_code == 200


def test_merging_a_backup_does_not_duplicate(registered):
    registered.issue('web1.corp.example.com')
    archive = BackupService.create_backup(password='pw')

    summary = restore(archive, 'merge')

    assert summary['acme'] == {'created': 0, 'skipped': 4}
    assert (Issuer.objects.count(), EnrollmentKey.objects.count(), Account.objects.count()) == (1, 1, 1)


def test_older_backups_without_acme_still_restore(registered):
    archive = BackupService.parse_backup(BackupService.create_backup(password='pw'), 'pw')
    del archive['data']['acme']

    assert BackupService.restore_backup(archive, mode='merge')['acme'] == {'created': 0, 'skipped': 0}
