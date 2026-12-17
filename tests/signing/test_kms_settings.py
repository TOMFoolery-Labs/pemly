"""Setting up AWS KMS from the settings page."""

import pytest
from django.urls import reverse

from core.models import AppSettings, AuditLog, CertificateAuthority
from core.signing import SigningError, available_backends, get_backend
from tests.factories import AdministratorUserFactory, AuditorUserFactory, SuperAdminUserFactory
from tests.signing.test_key_backends import create_root

pytestmark = pytest.mark.django_db

KEY_ID, SECRET = 'AKIAEXAMPLE123456789', 'example-secret-value'
VALID = {'region': 'us-east-1', 'access_key_id': KEY_ID, 'secret_access_key': SECRET}


@pytest.fixture
def kms(fake_kms, settings):
    """A reachable KMS that the environment does not configure."""
    settings.AWS_KMS_REGION = ''
    return fake_kms


@pytest.fixture
def admin(client):
    client.force_login(SuperAdminUserFactory())
    return client


def save(client, **data):
    return client.post(reverse('core:key_storage'), data)


def test_connecting_makes_kms_usable_straight_away(admin, kms):
    assert available_backends() == []
    assert save(admin, **VALID).status_code == 302

    stored = AppSettings.get()
    assert SECRET not in stored.kms_secret_access_key_encrypted
    assert stored.get_kms_secret_access_key() == SECRET
    _, root = create_root(admin, 'aws_kms')
    assert root.can_sign
    root.refresh_crl(force=True)
    assert kms.client_options['region_name'] == 'us-east-1'
    assert kms.client_options['aws_access_key_id'] == KEY_ID
    assert kms.client_options['aws_secret_access_key'] == SECRET


def test_without_a_key_the_usual_aws_credentials_are_used(admin, kms):
    save(admin, region='eu-west-2')
    get_backend('aws_kms').check()
    assert kms.client_options['region_name'] == 'eu-west-2'
    assert 'aws_access_key_id' not in kms.client_options


def test_secret_is_never_sent_back_or_logged(admin, kms):
    save(admin, **VALID)
    assert SECRET not in admin.get(reverse('core:settings')).content.decode()
    kms.error = 'AccessDeniedException'
    assert SECRET not in save(admin, **VALID).content.decode()
    entry = AuditLog.objects.get(action=AuditLog.Action.KEY_STORAGE_CHANGED)
    assert SECRET not in str(entry.details)
    assert entry.details['secret_changed'] is True
    assert entry.details['new_access_key_id'] == KEY_ID


def test_blank_secret_keeps_the_stored_one_only_for_the_same_key(admin, kms):
    save(admin, **VALID)
    save(admin, region='us-west-2', access_key_id=KEY_ID)
    stored = AppSettings.get()
    assert (stored.kms_region, stored.get_kms_secret_access_key()) == ('us-west-2', SECRET)

    response = save(admin, region='us-west-2', access_key_id='AKIAOTHER12345678901')
    assert 'Enter the secret access key' in response.content.decode()
    assert AppSettings.get().kms_access_key_id == KEY_ID


def test_switching_to_a_role_forgets_the_secret(admin, kms):
    save(admin, **VALID)
    save(admin, region='us-east-1')
    stored = AppSettings.get()
    assert (stored.kms_access_key_id, stored.kms_secret_access_key_encrypted) == ('', '')


@pytest.mark.parametrize('change', [
    {'region': ''}, {'region': 'evil.example.com/'}, {'region': 'us-east-1.example.com'},
    {'access_key_id': 'not a key'}, {'access_key_id': 'ASIAEXAMPLE123456789'},
    {'access_key_id': ''}, {'secret_access_key': ''},
])
def test_invalid_input_is_refused(admin, kms, change):
    assert save(admin, **{**VALID, **change}).status_code == 200
    assert AppSettings.get().kms_region == ''
    assert kms.calls == []


def test_a_failed_connection_is_only_saved_when_confirmed(admin, kms):
    kms.error = 'UnrecognizedClientException'
    response = save(admin, **VALID)
    assert 'UnrecognizedClientException' in response.content.decode()
    assert AppSettings.get().kms_region == ''

    assert save(admin, **VALID, confirm='on').status_code == 302
    assert AppSettings.get().kms_region == 'us-east-1'
    assert AuditLog.objects.get(
        action=AuditLog.Action.KEY_STORAGE_CHANGED
    ).details['saved_despite_problems'] is True


class TestWithACaInKms:
    @pytest.fixture
    def root(self, admin, kms):
        save(admin, **VALID)
        return create_root(admin, 'aws_kms')[1]

    def test_losing_access_to_its_key_needs_confirming(self, admin, kms, root):
        # The new settings connect, but to an account or region without this key.
        del kms.keys[root.key_reference]
        response = save(admin, region='us-west-2', access_key_id=KEY_ID)
        assert 'Root will stop signing' in response.content.decode()
        assert AppSettings.get().kms_region == 'us-east-1'

    def test_turning_off_needs_confirming(self, admin, root):
        response = save(admin, action='disable')
        assert 'Root keeps its key in AWS KMS' in response.content.decode()
        assert AppSettings.get().kms_region == 'us-east-1'

        assert save(admin, action='disable', confirm='on').status_code == 302
        stored = AppSettings.get()
        assert (stored.kms_region, stored.kms_access_key_id, stored.kms_secret_access_key_encrypted) == ('', '', '')
        with pytest.raises(SigningError, match='not configured'):
            CertificateAuthority.objects.get(pk=root.pk).signing_key()


def test_returning_after_login_lands_on_the_settings_page(admin):
    assert admin.get(reverse('core:key_storage')).url == reverse('core:settings')


def test_turning_off_when_unused(admin, kms):
    save(admin, **VALID)
    assert save(admin, action='disable').status_code == 302
    assert available_backends() == []


def test_testing_does_not_save(admin, kms):
    url = reverse('core:key_storage_test')
    assert admin.post(url, VALID).json() == {'ok': True, 'problems': []}
    kms.error = 'AccessDeniedException'
    result = admin.post(url, VALID).json()
    assert result['ok'] is False and 'AccessDeniedException' in result['problems'][0]
    assert admin.post(url, {'region': 'nope'}).json()['ok'] is False
    assert AppSettings.get().kms_region == ''


def test_environment_wins_and_locks_the_form(admin, kms, settings):
    save(admin, **VALID)
    settings.AWS_KMS_REGION = 'eu-central-1'
    get_backend('aws_kms').check()
    assert kms.client_options['region_name'] == 'eu-central-1'
    assert 'aws_access_key_id' not in kms.client_options

    assert 'id="kms-form"' not in admin.get(reverse('core:settings')).content.decode()
    save(admin, action='disable', confirm='on')
    assert AppSettings.get().kms_region == 'us-east-1'
    assert admin.post(reverse('core:key_storage_test'), VALID).json()['ok'] is False


def test_an_unreadable_secret_is_reported(admin, kms):
    save(admin, **VALID)
    AppSettings.objects.update(kms_secret_access_key_encrypted='written with another ENCRYPTION_KEY')
    page = admin.get(reverse('core:settings')).content.decode()
    assert 'cannot be decrypted' in page
    assert 'Enter the secret access key' in save(admin, region='us-east-1', access_key_id=KEY_ID).content.decode()
    assert save(admin, **VALID).status_code == 302


@pytest.mark.parametrize('factory,sees_page', [(AdministratorUserFactory, True), (AuditorUserFactory, False)])
def test_only_super_admins_can_change_it(client, kms, factory, sees_page):
    client.force_login(factory())
    assert save(client, **VALID).status_code == 403
    assert client.post(reverse('core:key_storage_test'), VALID).status_code == 403
    page = client.get(reverse('core:settings'))
    assert (page.status_code == 200) is sees_page
    assert b'id="kms-form"' not in page.content
    assert AppSettings.get().kms_region == ''


def test_saving_other_settings_leaves_kms_alone(admin, kms):
    save(admin, **VALID)
    admin.post(reverse('core:settings'), {
        'email_backend': 'smtp', 'smtp_port': 587, 'mailgun_region': 'us', 'kms_region': 'eu-west-1',
    })
    stored = AppSettings.get()
    assert (stored.kms_region, stored.get_kms_secret_access_key()) == ('us-east-1', SECRET)
