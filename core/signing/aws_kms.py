"""CA keys held in AWS KMS."""

from dataclasses import dataclass, field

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


@dataclass(frozen=True)
class KmsConfig:
    """How to reach KMS. Without an access key, boto3 finds credentials itself."""

    region: str = ''
    access_key_id: str = ''
    secret_access_key: str = field(default='', repr=False)

    @property
    def credentials(self) -> dict:
        if not self.access_key_id:
            return {}
        return {
            'aws_access_key_id': self.access_key_id,
            'aws_secret_access_key': self.secret_access_key,
        }


def managed_by_environment() -> bool:
    """Whether the server's environment sets KMS up, which overrides the web settings."""
    return bool(settings.AWS_KMS_REGION)


def current_config() -> KmsConfig:
    if managed_by_environment():
        # Never mixed with the stored access key: whoever set the environment expects
        # the usual AWS credential sources to apply.
        return KmsConfig(region=settings.AWS_KMS_REGION)

    from core.models import AppSettings

    stored = AppSettings.get()
    if not stored.kms_region:
        return KmsConfig()
    try:
        secret = stored.get_kms_secret_access_key()
    except Exception:
        raise SigningError("The stored AWS secret access key cannot be decrypted. Enter it again.")
    return KmsConfig(stored.kms_region, stored.kms_access_key_id, secret)


# The longest AWS allows. Until then the deletion can be cancelled in the AWS console.
DELETION_WAIT_DAYS = 30


class AwsKmsBackend(KeyBackend):
    name = 'aws_kms'
    label = 'AWS KMS'
    reference_help = 'Key ID, ARN or alias of an asymmetric SIGN_VERIFY key'

    def __init__(self, config: KmsConfig | None = None):
        """Use `config` if given, to try settings before they are saved."""
        self._config = config

    def is_configured(self) -> bool:
        if self._config:
            return bool(self._config.region)
        if managed_by_environment():
            return True
        from core.models import AppSettings
        return bool(AppSettings.get().kms_region)

    def _call(self, operation: str, **kwargs) -> dict:
        # Imported here because boto3 is slow to load and most installs never use it.
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError

        kms = self._config or current_config()
        try:
            client = boto3.client(
                'kms',
                region_name=kms.region,
                endpoint_url=settings.AWS_KMS_ENDPOINT_URL or None,
                config=Config(connect_timeout=5, read_timeout=15, retries={'max_attempts': 3}),
                **kms.credentials,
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

    can_schedule_deletion = True

    def schedule_deletion(self, reference):
        result = self._call(
            'schedule_key_deletion', KeyId=reference, PendingWindowInDays=DELETION_WAIT_DAYS
        )
        return result['DeletionDate']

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
