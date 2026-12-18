"""What happens around ACME: expiry warnings, abandoned orders, and unexpected failures."""

from datetime import timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.utils import timezone

from acme import views
from acme.models import Order
from core.models import AppSettings, Certificate, CertificateStatus

pytestmark = pytest.mark.django_db


def warnings():
    settings = AppSettings.get()
    settings.email_enabled = settings.notify_expiration_warnings = True
    settings.save()
    out = StringIO()
    call_command('send_expiration_warnings', '--dry-run', stdout=out)
    return out.getvalue()


def test_a_renewed_certificate_is_not_warned_about(registered):
    registered.issue('web1.corp.example.com')
    registered.issue('web2.corp.example.com')
    Certificate.objects.update(not_after=timezone.now() + timedelta(days=20))
    registered.issue('web1.corp.example.com')  # renews the first, a month ahead as clients do

    output = warnings()

    assert 'web2.corp.example.com' in output
    assert 'web1.corp.example.com' not in output


def test_a_certificate_whose_renewal_was_revoked_is_warned_about(registered):
    registered.issue('web1.corp.example.com')
    Certificate.objects.update(not_after=timezone.now() + timedelta(days=20))
    registered.issue('web1.corp.example.com')
    Certificate.objects.filter(renewed_from__isnull=False).update(status=CertificateStatus.REVOKED)

    assert 'web1.corp.example.com' in warnings()


def test_abandoned_orders_are_cleared_out_but_issued_ones_kept(registered, monkeypatch):
    registered.issue('web1.corp.example.com')
    registered.order('web2.corp.example.com')
    Order.objects.update(created_at=timezone.now() - timedelta(days=8))
    monkeypatch.setattr(views.secrets, 'randbelow', lambda limit: 0)

    registered.order('web1.corp.example.com')

    assert sorted(Order.objects.values_list('status', flat=True)) == ['pending', 'valid']


def test_an_unexpected_failure_is_still_an_acme_error(registered, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError('database on fire')
    monkeypatch.setattr(views, '_names', broken)

    response = registered.order('web1.corp.example.com')

    assert response.status_code == 500
    assert response.json()['type'] == 'urn:ietf:params:acme:error:serverInternal'
    assert 'fire' not in response.content.decode()
    assert response['Replay-Nonce']
