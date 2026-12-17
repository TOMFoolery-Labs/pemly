"""Fixtures that provide a real CA key in each kind of key store."""

import base64
import json
import os
import subprocess
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.signing.issuer import generate_private_key

# Point this at a SoftHSM module to run the HSM tests. CI sets it, so there they
# cannot be skipped by accident.
SOFTHSM_MODULE = os.environ.get('PEMLY_TEST_PKCS11_MODULE', '')
SOFTHSM_UTIL = os.environ.get('PEMLY_TEST_SOFTHSM_UTIL', 'softhsm2-util')


@pytest.fixture(scope='session')
def softhsm_token(tmp_path_factory):
    if not SOFTHSM_MODULE:
        pytest.skip('PEMLY_TEST_PKCS11_MODULE is not set')
    root = tmp_path_factory.mktemp('softhsm')
    (root / 'tokens').mkdir()
    config = root / 'softhsm2.conf'
    config.write_text(f'directories.tokendir = {root}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n')
    os.environ['SOFTHSM2_CONF'] = str(config)
    subprocess.run(
        [SOFTHSM_UTIL, '--module', SOFTHSM_MODULE, '--init-token', '--free',
         '--label', 'pemly-test', '--pin', '1234', '--so-pin', '5678'],
        check=True, capture_output=True,
    )
    return 'pemly-test'


@pytest.fixture
def hsm(softhsm_token, settings):
    settings.PKCS11_MODULE = SOFTHSM_MODULE
    settings.PKCS11_TOKEN_LABEL = softhsm_token
    settings.PKCS11_PIN = '1234'
    return 'pkcs11'


class FakeKms:
    """
    Answers AWS KMS requests with real signatures.

    It sits below botocore's serializer, so every request the backend makes is
    validated against the real KMS API model before it gets here.
    """

    ALIAS = 'alias/pemly-ca'
    SPECS = {
        'RSA_2048': ('rsa', 2048), 'RSA_3072': ('rsa', 3072), 'RSA_4096': ('rsa', 4096),
        'ECC_NIST_P256': ('ecdsa', 256), 'ECC_NIST_P384': ('ecdsa', 384), 'ECC_NIST_P521': ('ecdsa', 521),
    }

    def __init__(self):
        self.keys = {}
        self.aliases = {}
        self.scheduled = {}  # ARN -> days until deletion
        self.usage = 'SIGN_VERIFY'
        self.error = None
        self.calls = []
        self.client_options = {}  # as passed to boto3 by the last call

    def add_key(self, algorithm, size):
        arn = f'arn:aws:kms:us-east-1:111122223333:key/{len(self.keys)}'
        self.keys[arn] = generate_private_key(algorithm, size)
        return arn

    def handle(self, model, params, **kwargs):
        body = json.loads(params['body'])
        self.calls.append((model.name, body))
        if self.error:
            return MagicMock(status_code=400), {'Error': {'Code': self.error, 'Message': 'denied'}}
        try:
            return MagicMock(status_code=200), getattr(self, model.name)(body)
        except KeyError:
            return MagicMock(status_code=400), {'Error': {'Code': 'NotFoundException', 'Message': 'no such key'}}

    def ListKeys(self, body):
        return {'Keys': []}

    def CreateKey(self, body):
        assert body['KeyUsage'] == 'SIGN_VERIFY'
        return {'KeyMetadata': {'Arn': self.add_key(*self.SPECS[body['KeySpec']])}}

    def ScheduleKeyDeletion(self, body):
        self.keys[body['KeyId']]
        self.scheduled[body['KeyId']] = body['PendingWindowInDays']
        return {'KeyId': body['KeyId'], 'DeletionDate': datetime(2030, 1, 31, tzinfo=timezone.utc)}

    def GetPublicKey(self, body):
        arn = self.aliases.get(body['KeyId'], body['KeyId'])
        der = self.keys[arn].public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return {'KeyId': arn, 'PublicKey': der, 'KeyUsage': self.usage}

    def Sign(self, body):
        assert body['MessageType'] == 'DIGEST'
        key, digest = self.keys[body['KeyId']], base64.b64decode(body['Message'])
        scheme, bits = body['SigningAlgorithm'].rsplit('_SHA_', 1)
        algorithm = Prehashed({'256': hashes.SHA256(), '384': hashes.SHA384(), '512': hashes.SHA512()}[bits])
        if isinstance(key, ec.EllipticCurvePrivateKey):
            # KMS rejects any digest but the curve's own.
            assert scheme == 'ECDSA' and {256: '256', 384: '384', 521: '512'}[key.key_size] == bits
            return {'Signature': key.sign(digest, ec.ECDSA(algorithm))}
        assert scheme == 'RSASSA_PKCS1_V1_5'
        return {'Signature': key.sign(digest, padding.PKCS1v15(), algorithm)}


@pytest.fixture
def fake_kms(settings):
    import boto3

    settings.AWS_KMS_REGION = 'us-east-1'
    fake = FakeKms()
    real_client = boto3.client

    def client(*args, **kwargs):
        fake.client_options = kwargs
        # Placeholder credentials, so a test never goes looking for real ones.
        created = real_client(*args, **{'aws_access_key_id': 'x', 'aws_secret_access_key': 'x', **kwargs})
        created.meta.events.register('before-call.kms', fake.handle)
        return created

    with patch('boto3.client', client):
        yield fake


@pytest.fixture(params=['database', 'pkcs11', 'aws_kms'])
def key_backend(request):
    """Run a test once per key store."""
    if request.param == 'pkcs11':
        request.getfixturevalue('hsm')
    elif request.param == 'aws_kms':
        request.getfixturevalue('fake_kms')
    return request.param
