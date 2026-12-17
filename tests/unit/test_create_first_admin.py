"""Tests for the first-run administrator, used by the container and the Linux packages."""

from io import StringIO

import pytest
from django.contrib.auth.models import User
from django.core.management import call_command

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ('USERNAME', 'EMAIL', 'PASSWORD'):
        monkeypatch.delenv(f'PEMLY_ADMIN_{name}', raising=False)


def run(**options):
    output = StringIO()
    call_command('create_first_admin', stdout=output, **options)
    return output.getvalue()


def test_prints_a_password_that_works():
    output = run()

    # The documentation tells people to search the container log for this.
    assert 'first administrator' in output
    password = next(line.split(': ')[1] for line in output.splitlines() if 'password: ' in line)
    user = User.objects.get()
    assert user.username == 'admin' and user.is_superuser
    assert user.check_password(password)


def test_a_chosen_password_is_not_printed(monkeypatch):
    monkeypatch.setenv('PEMLY_ADMIN_PASSWORD', 'chosen-by-hand')

    output = run(username='root')

    assert 'chosen-by-hand' not in output
    assert User.objects.get(username='root').check_password('chosen-by-hand')


def test_does_nothing_once_a_user_exists():
    User.objects.create_user('someone', password='unchanged-password')

    assert run() == ''
    assert User.objects.count() == 1
