import secrets
import uuid
from datetime import timedelta

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth.models import User
from django.db import models
from django.utils import timezone

from core.models import Certificate, CertificateAuthority

ORDER_LIFETIME = timedelta(hours=1)
NONCE_LIFETIME = timedelta(hours=1)
# A check runs in a thread that dies with its worker process. After this long it is taken
# to have died, and the client is told to start again.
VALIDATION_DEADLINE = timedelta(minutes=2)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def _command_line_safe(size: int) -> str:
    """
    A random token that can be given to a command as it is.

    One starting with "-" is read by certbot and others as an option, not a value.
    """
    while True:
        token = secrets.token_urlsafe(size)
        if token[0].isalnum():
            return token


class Issuer(models.Model):
    """Turns ACME on for one CA. A CA without one, or with it disabled, issues nothing here."""

    ca = models.OneToOneField(CertificateAuthority, on_delete=models.CASCADE, related_name='acme')
    enabled = models.BooleanField(default=False)
    validity_days = models.PositiveIntegerField(
        default=90, help_text="How long the certificates it issues are valid"
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"ACME for {self.ca.name}"

    @property
    def available(self) -> bool:
        return self.enabled and self.ca.can_sign


class EnrollmentKey(models.Model):
    """
    Lets ACME clients register, and limits the names they can ask for.

    The secret is kept encrypted rather than hashed: checking a client's registration
    means computing an HMAC with it.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    issuer = models.ForeignKey(Issuer, on_delete=models.CASCADE, related_name='keys')
    name = models.CharField(max_length=255, help_text="What uses this key, such as 'Web servers'")
    key_id = models.CharField(max_length=32, unique=True, editable=False)
    secret_encrypted = models.TextField(editable=False)
    allowed_names = models.JSONField(
        default=list,
        help_text="Names it may get certificates for: exact names, or *.example.com for everything under one",
    )
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Owns the certificates issued through this key, and is sent their expiry warnings.
    created_by = models.ForeignKey(User, on_delete=models.PROTECT, related_name='acme_keys')

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return self.name

    @classmethod
    def generate(cls, **fields) -> tuple['EnrollmentKey', str]:
        """Create a key, returning it with the secret, which cannot be read back later."""
        secret = _command_line_safe(32)
        key = cls(key_id=_command_line_safe(12), **fields)
        key.secret_encrypted = Fernet(settings.ENCRYPTION_KEY.encode()).encrypt(secret.encode()).decode()
        key.save()
        return key, secret

    def get_secret(self) -> str:
        return Fernet(settings.ENCRYPTION_KEY.encode()).decrypt(self.secret_encrypted.encode()).decode()

    @property
    def usable(self) -> bool:
        return self.is_active and (self.expires_at is None or self.expires_at > timezone.now())


class Account(models.Model):
    """An ACME client, identified by its public key."""

    class Status(models.TextChoices):
        VALID = 'valid'
        DEACTIVATED = 'deactivated'  # by the client
        REVOKED = 'revoked'  # by an administrator

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    key = models.ForeignKey(EnrollmentKey, on_delete=models.CASCADE, related_name='accounts')
    issuer = models.ForeignKey(Issuer, on_delete=models.CASCADE, related_name='accounts')
    jwk = models.JSONField()
    thumbprint = models.CharField(max_length=64)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.VALID)
    contact = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(fields=['issuer', 'thumbprint'], name='acme_account_key_once_per_issuer'),
        ]

    def __str__(self):
        return f"{self.key.name} ({self.thumbprint[:8]})"

    @property
    def usable(self) -> bool:
        return self.status == self.Status.VALID and self.key.usable


class Order(models.Model):
    class Status(models.TextChoices):
        PENDING = 'pending'
        READY = 'ready'
        PROCESSING = 'processing'
        VALID = 'valid'
        INVALID = 'invalid'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name='orders')
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    # DNS names, lower case, in the order asked for. A wildcard keeps its "*.".
    identifiers = models.JSONField()
    error = models.JSONField(null=True, blank=True)
    # Restoring a backup replaces every certificate, which must not take the order with it.
    certificate = models.ForeignKey(
        Certificate, on_delete=models.SET_NULL, null=True, blank=True, related_name='acme_orders'
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ['-created_at']

    @property
    def expired(self) -> bool:
        return self.expires_at <= timezone.now()


class Authorization(models.Model):
    """Whether the account has shown that it controls one name, for one order."""

    class Status(models.TextChoices):
        PENDING = 'pending'
        VALID = 'valid'
        INVALID = 'invalid'
        DEACTIVATED = 'deactivated'
        EXPIRED = 'expired'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    order = models.ForeignKey(Order, on_delete=models.CASCADE, related_name='authorizations')
    # Without the "*." of a wildcard, which `wildcard` records instead.
    name = models.CharField(max_length=253)
    wildcard = models.BooleanField(default=False)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)

    class Meta:
        ordering = ['name']


class Challenge(models.Model):
    class Type(models.TextChoices):
        HTTP = 'http-01'
        DNS = 'dns-01'

    class Status(models.TextChoices):
        PENDING = 'pending'
        PROCESSING = 'processing'
        VALID = 'valid'
        INVALID = 'invalid'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    authorization = models.ForeignKey(Authorization, on_delete=models.CASCADE, related_name='challenges')
    type = models.CharField(max_length=20, choices=Type.choices)
    token = models.CharField(max_length=64, default=new_token, editable=False)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    error = models.JSONField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    validated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['type']


class UsedNonce(models.Model):
    """
    A nonce that a request has already used, so that a recorded request cannot be replayed.

    Nonces are not stored when they are handed out, which anybody can ask for without limit.
    """

    value = models.CharField(max_length=64, primary_key=True)
    used_at = models.DateTimeField(auto_now_add=True, db_index=True)
