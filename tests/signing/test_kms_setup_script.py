"""The script that people paste into AWS CloudShell to give Pemly access to KMS."""

import html
import json
import re
import subprocess
from pathlib import Path

import pytest
from django.conf import settings
from django.urls import reverse

from core.signing import aws_kms
from tests.factories import AdministratorUserFactory, SuperAdminUserFactory

SCRIPT = (Path(settings.BASE_DIR) / 'templates' / 'settings' / 'aws_kms_setup.sh').read_text()


def statements():
    policy = re.search(r'<<JSON\n(.*?)\nJSON\n', SCRIPT, re.DOTALL).group(1)
    return {statement['Sid']: statement for statement in json.loads(policy)['Statement']}


def test_policy_allows_exactly_what_the_backend_calls():
    source = Path(aws_kms.__file__).read_text()
    called = {
        'kms:' + ''.join(word.title() for word in name.split('_'))
        for name in re.findall(r"_call\(\s*'(\w+)'", source)
    }
    allowed = set()
    for statement in statements().values():
        actions = statement['Action']
        allowed.update([actions] if isinstance(actions, str) else actions)

    # Creating a key with tags needs this as well
    assert allowed == called | {'kms:TagResource'}


def test_policy_matches_how_the_backend_creates_and_deletes_keys(fake_kms):
    policy = statements()
    backend = aws_kms.AwsKmsBackend(aws_kms.KmsConfig('us-east-1'))
    arn = backend.create_key('Root', 'ecdsa', 256)
    backend.schedule_deletion(arn)
    requests = dict(fake_kms.calls)

    tags = {f"aws:RequestTag/{tag['TagKey']}": tag['TagValue'] for tag in requests['CreateKey']['Tags']}
    assert policy['LabelThem']['Condition']['StringEquals'] == tags
    usage = policy['CreateSigningKeys']['Condition']['StringEquals']['kms:KeyUsage']
    assert usage == requests['CreateKey']['KeyUsage']
    days = policy['DeleteThem']['Condition']['NumericGreaterThanEquals']['kms:ScheduleKeyDeletionPendingWindowInDays']
    assert requests['ScheduleKeyDeletion']['PendingWindowInDays'] >= int(days)


def test_script_survives_being_pasted():
    assert subprocess.run(['bash', '-n'], input=SCRIPT, text=True).returncode == 0
    assert SCRIPT.isascii()
    # An interactive shell completes file names at a tab, and expands history at "!" unless
    # a space or "=" follows
    assert '\t' not in SCRIPT
    assert not re.search(r'![^ =]', SCRIPT)
    # In a subshell, so that a failure does not close the terminal
    code = [line for line in SCRIPT.splitlines() if not line.startswith('#')]
    assert (code[0], code[-1]) == ('(', ')')


@pytest.mark.django_db
def test_settings_page_shows_the_script_unchanged_to_super_admins_only(client):
    client.force_login(SuperAdminUserFactory())
    page = client.get(reverse('core:settings')).content.decode()
    shown = re.search(r'<pre id="kms-script"[^>]*>(.*?)</pre>', page, re.DOTALL).group(1)
    assert '<' not in shown
    assert html.unescape(shown) == SCRIPT

    client.force_login(AdministratorUserFactory())
    assert 'kms-script' not in client.get(reverse('core:settings')).content.decode()
