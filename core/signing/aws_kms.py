"""CA keys held in AWS KMS."""

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key
from django.conf import settings

from .base import KeyBackend, SigningError

_KEY_SPECS = {
    ('rsa', 2048): 'RSA_2048',
    ('rsa', 3072): 'RSA_3072',
    ('rsa', 4096): 'RSA_4096',
    ('ecdsa', 256): 'ECC_NIST_P256',
    ('ecdsa', 384): 'ECC_NIST_P384',
    ('ecdsa', 521): 'ECC_NIST_P521',
}


class AwsKmsBackend(KeyBackend):
    name = 'aws_kms'
    label = 'AWS KMS'
    reference_help = 'Key ID, ARN or alias of an asymmetric SIGN_VERIFY key'

    def is_configured(self) -> bool:
        return bool(settings.AWS_KMS_REGION)

    def _call(self, operation: str, **kwargs) -> dict:
        # Imported here because boto3 is slow to load and most installs never use it.
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            client = boto3.client(
                'kms',
                region_name=settings.AWS_KMS_REGION,
                endpoint_url=settings.AWS_KMS_ENDPOINT_URL or None,
                config=Config(connect_timeout=5, read_timeout=15, retries={'max_attempts': 3}),
            )
            return getattr(client, operation)(**kwargs)
        except ClientError as exc:
            error = exc.response.get('Error', {})
            raise SigningError(
                f"AWS KMS {operation} failed: {error.get('Code', 'Unknown')}: {error.get('Message', '')}"
            )
        except BotoCoreError as exc:
            raise SigningError(f"AWS KMS {operation} failed: {exc}")

    def check(self) -> None:
        self._call('list_keys', Limit=1)

    def create_key(self, label: str, algorithm: str, size: int) -> str:
        spec = _KEY_SPECS.get((algorithm, size))
        if spec is None:
            raise SigningError(f"AWS KMS does not support {algorithm.upper()} {size}-bit keys")
        result = self._call(
            'create_key',
            KeySpec=spec,
            KeyUsage='SIGN_VERIFY',
            Description=f'Pemly CA: {label}'[:8192],
            Tags=[{'TagKey': 'CreatedBy', 'TagValue': 'pemly'}],
        )
        return result['KeyMetadata']['Arn']

    def resolve(self, reference: str):
        result = self._call('get_public_key', KeyId=reference)
        if result['KeyUsage'] != 'SIGN_VERIFY':
            raise SigningError("That AWS KMS key is not a signing key (its usage must be SIGN_VERIFY)")
        # KeyId comes back as an ARN even when an alias was asked for. Storing the ARN
        # means repointing the alias later cannot swap the key underneath the CA.
        return result['KeyId'], load_der_public_key(result['PublicKey'])

    def sign_digest(self, reference, digest, algorithm, public_key) -> bytes:
        scheme = 'RSASSA_PKCS1_V1_5' if isinstance(public_key, rsa.RSAPublicKey) else 'ECDSA'
        result = self._call(
            'sign',
            KeyId=reference,
            Message=digest,
            MessageType='DIGEST',
            SigningAlgorithm=f'{scheme}_SHA_{algorithm.digest_size * 8}',
        )
        return result['Signature']
