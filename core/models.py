import uuid

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.contrib.auth.models import User
from django.db import models
from django.utils import timezone


class KeyAlgorithm(models.TextChoices):
    """Supported key algorithms."""
    RSA = 'rsa', 'RSA'
    ECDSA = 'ecdsa', 'ECDSA'


class CertificateType(models.TextChoices):
    """Types of certificates that can be issued."""
    SERVER_TLS = 'server_tls', 'Server TLS'
    CLIENT_AUTH = 'client_auth', 'Client Authentication'
    EMAIL_PROTECTION = 'email_protection', 'Email Protection (S/MIME)'
    DOCUMENT_SIGNING = 'document_signing', 'Document Signing'
    USER_AUTHENTICATION = 'user_authentication', 'User Authentication (Smart Card/PIV)'


class CertificateStatus(models.TextChoices):
    """Certificate lifecycle status."""
    ACTIVE = 'active', 'Active'
    REVOKED = 'revoked', 'Revoked'
    EXPIRED = 'expired', 'Expired'


class RevocationReason(models.TextChoices):
    """Standard certificate revocation reasons (RFC 5280)."""
    UNSPECIFIED = 'unspecified', 'Unspecified'
    KEY_COMPROMISE = 'key_compromise', 'Key Compromise'
    CA_COMPROMISE = 'ca_compromise', 'CA Compromise'
    AFFILIATION_CHANGED = 'affiliation_changed', 'Affiliation Changed'
    SUPERSEDED = 'superseded', 'Superseded'
    CESSATION_OF_OPERATION = 'cessation_of_operation', 'Cessation of Operation'
    CERTIFICATE_HOLD = 'certificate_hold', 'Certificate Hold'
    PRIVILEGE_WITHDRAWN = 'privilege_withdrawn', 'Privilege Withdrawn'


def _revocation_reason_flags() -> dict:
    from cryptography import x509
    return {
        RevocationReason.KEY_COMPROMISE: x509.ReasonFlags.key_compromise,
        RevocationReason.CA_COMPROMISE: x509.ReasonFlags.ca_compromise,
        RevocationReason.AFFILIATION_CHANGED: x509.ReasonFlags.affiliation_changed,
        RevocationReason.SUPERSEDED: x509.ReasonFlags.superseded,
        RevocationReason.CESSATION_OF_OPERATION: x509.ReasonFlags.cessation_of_operation,
        RevocationReason.CERTIFICATE_HOLD: x509.ReasonFlags.certificate_hold,
        RevocationReason.PRIVILEGE_WITHDRAWN: x509.ReasonFlags.privilege_withdrawn,
    }


# How each reason is written in a CRL. "Unspecified" has no entry: it is written by omission.
REVOCATION_REASON_FLAGS = _revocation_reason_flags()


class CAType(models.TextChoices):
    """Types of Certificate Authorities."""
    ROOT = 'root', 'Root CA'
    INTERMEDIATE = 'intermediate', 'Intermediate CA'


class CAStatus(models.TextChoices):
    """CA operational status."""
    ACTIVE = 'active', 'Active'
    AIR_GAPPED = 'air_gapped', 'Air-Gapped (Key Removed)'
    PENDING = 'pending', 'Pending (Awaiting Certificate)'
    REVOKED = 'revoked', 'Revoked'
    EXPIRED = 'expired', 'Expired'


class KeyBackendType(models.TextChoices):
    """Where a CA's private key is held."""
    DATABASE = 'database', 'Pemly database (encrypted)'
    PKCS11 = 'pkcs11', 'HSM (PKCS#11)'
    AWS_KMS = 'aws_kms', 'AWS KMS'


class CertificateAuthorityQuerySet(models.QuerySet):
    def with_private_key(self):
        """CAs whose key is reachable: stored here, or held in an HSM or KMS."""
        return self.exclude(private_key_pem_encrypted='', key_reference='')


class CertificateAuthority(models.Model):
    """
    Certificate Authority for signing certificates.

    Supports hierarchical CA structure: Root CA → Intermediate CA(s) → Certificates.
    The private key is either encrypted at rest here using Fernet, or held in an
    external store (HSM or KMS) that signs on request; see core.signing.
    """
    objects = CertificateAuthorityQuerySet.as_manager()

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255, help_text="Friendly name for this CA")
    common_name = models.CharField(max_length=255)
    organization = models.CharField(max_length=255)
    organizational_unit = models.CharField(max_length=255, blank=True)
    country = models.CharField(max_length=2, help_text="Two-letter country code")
    state = models.CharField(max_length=255)
    locality = models.CharField(max_length=255)

    # CA hierarchy
    ca_type = models.CharField(
        max_length=20,
        choices=CAType.choices,
        default=CAType.ROOT,
        help_text="Whether this is a root or intermediate CA"
    )
    parent = models.ForeignKey(
        'self',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='children',
        help_text="Parent CA that signed this CA's certificate"
    )
    status = models.CharField(
        max_length=20,
        choices=CAStatus.choices,
        default=CAStatus.ACTIVE
    )
    path_length = models.IntegerField(
        null=True,
        blank=True,
        help_text="Maximum CA path length constraint (0 = can only sign end-entity certs)"
    )

    # Key configuration
    key_algorithm = models.CharField(
        max_length=10,
        choices=KeyAlgorithm.choices,
        default=KeyAlgorithm.RSA
    )
    key_size = models.IntegerField(
        default=4096,
        help_text="Key size in bits (RSA: 2048, 4096; ECDSA: 256, 384)"
    )
    validity_years = models.IntegerField(default=10)
    key_backend = models.CharField(
        max_length=20,
        choices=KeyBackendType.choices,
        default=KeyBackendType.DATABASE,
        help_text="Where the private key is held"
    )
    key_reference = models.CharField(
        max_length=2048,
        blank=True,
        help_text="Identifies the key in an external store (HSM key ID or KMS key ARN)"
    )
    key_created_by_pemly = models.BooleanField(
        default=False,
        help_text="Whether Pemly generated the external key, rather than being given it"
    )

    # Certificate data
    certificate_pem = models.TextField(blank=True)
    private_key_pem_encrypted = models.TextField(blank=True)
    public_key_pem = models.TextField(blank=True)
    csr_pem = models.TextField(blank=True, help_text="CSR for pending intermediates awaiting external signing")
    serial_number = models.CharField(max_length=255, blank=True)

    # Validity dates
    not_before = models.DateTimeField(null=True, blank=True)
    not_after = models.DateTimeField(null=True, blank=True)

    # Legacy status field (kept for backwards compatibility)
    is_active = models.BooleanField(default=True)

    # Air-gap tracking
    key_removed_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When the private key was removed for air-gapping"
    )
    key_removed_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='airgapped_cas',
        help_text="User who removed the private key"
    )

    # CRL cache
    crl_pem = models.TextField(blank=True, help_text="Cached CRL in PEM format")
    crl_der = models.BinaryField(blank=True, null=True, help_text="Cached CRL in DER format")
    crl_generated_at = models.DateTimeField(null=True, blank=True)
    crl_next_update = models.DateTimeField(null=True, blank=True)
    crl_number = models.PositiveBigIntegerField(
        default=0, help_text="Number of the latest CRL; each one issued is numbered one higher"
    )

    # OCSP Responder configuration
    ocsp_responder_url = models.URLField(
        blank=True,
        help_text="URL of the OCSP responder for this CA (included in issued certificates)"
    )
    ocsp_certificate_pem = models.TextField(
        blank=True,
        help_text="OCSP signing certificate (delegated responder)"
    )
    ocsp_private_key_pem_encrypted = models.TextField(
        blank=True,
        help_text="Encrypted OCSP signing private key"
    )
    ocsp_serial_number = models.CharField(max_length=255, blank=True)
    ocsp_not_before = models.DateTimeField(null=True, blank=True)
    ocsp_not_after = models.DateTimeField(null=True, blank=True)

    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='created_cas'
    )

    class Meta:
        verbose_name = "Certificate Authority"
        verbose_name_plural = "Certificate Authorities"
        ordering = ['-created_at']

    def __str__(self):
        return self.name

    def set_private_key(self, plaintext_key: str) -> None:
        """Encrypt and store the private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.private_key_pem_encrypted = f.encrypt(plaintext_key.encode()).decode()

    def get_private_key(self) -> str:
        """Decrypt and return the private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not self.private_key_pem_encrypted:
            return ""
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.private_key_pem_encrypted.encode()).decode()

    def set_ocsp_private_key(self, plaintext_key: str) -> None:
        """Encrypt and store the OCSP signing private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.ocsp_private_key_pem_encrypted = f.encrypt(plaintext_key.encode()).decode()

    def get_ocsp_private_key(self) -> str:
        """Decrypt and return the OCSP signing private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not self.ocsp_private_key_pem_encrypted:
            return ""
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.ocsp_private_key_pem_encrypted.encode()).decode()

    @property
    def has_ocsp_responder(self) -> bool:
        """Check if OCSP responder is configured for this CA."""
        return bool(self.ocsp_certificate_pem and self.ocsp_private_key_pem_encrypted)

    @property
    def ocsp_is_expired(self) -> bool:
        """Check if the OCSP signing certificate has expired."""
        if not self.ocsp_not_after:
            return False
        return timezone.now() > self.ocsp_not_after

    @property
    def is_expired(self) -> bool:
        """Check if the CA certificate has expired."""
        if not self.not_after:
            return False
        return timezone.now() > self.not_after

    @property
    def days_until_expiry(self) -> int | None:
        """Days until CA certificate expires."""
        if not self.not_after:
            return None
        delta = self.not_after - timezone.now()
        return max(0, delta.days)

    @property
    def is_root(self) -> bool:
        """Check if this is a root CA."""
        return self.ca_type == CAType.ROOT

    @property
    def is_intermediate(self) -> bool:
        """Check if this is an intermediate CA."""
        return self.ca_type == CAType.INTERMEDIATE

    @property
    def is_air_gapped(self) -> bool:
        """Check if private key has been removed."""
        return self.status == CAStatus.AIR_GAPPED

    @property
    def can_sign(self) -> bool:
        """Check if this CA can sign certificates."""
        return (
            self.status == CAStatus.ACTIVE and
            self.has_private_key and
            not self.is_expired
        )

    @property
    def has_external_key(self) -> bool:
        """Check if the private key is held in an HSM or KMS."""
        return self.key_backend != KeyBackendType.DATABASE

    @property
    def has_private_key(self) -> bool:
        """Check if there is a private key to sign with, wherever it is held."""
        if self.has_external_key:
            return bool(self.key_reference)
        return bool(self.private_key_pem_encrypted)

    @property
    def has_exportable_key(self) -> bool:
        """Check if the private key can be exported or removed for air-gapping."""
        return not self.has_external_key and bool(self.private_key_pem_encrypted)

    def attach_key(self, ca_key) -> None:
        """Record a core.signing.CAKey as this CA's private key."""
        self.key_backend = ca_key.backend
        self.key_reference = ca_key.reference
        self.key_created_by_pemly = bool(ca_key.reference) and ca_key.created
        self.key_algorithm, self.key_size = ca_key.spec
        if ca_key.pem:
            self.set_private_key(ca_key.pem)

    @property
    def can_delete_external_key(self) -> bool:
        """
        Whether Pemly may offer to delete the key along with this CA.

        Only for a key Pemly made itself, so that nothing outside Pemly is likely to
        depend on it, and that no other CA here uses.
        """
        from core.signing import SigningError, get_backend

        if not (self.has_external_key and self.key_reference and self.key_created_by_pemly):
            return False
        try:
            if not get_backend(self.key_backend).can_schedule_deletion:
                return False
        except SigningError:
            return False
        return not CertificateAuthority.objects.filter(
            key_backend=self.key_backend, key_reference=self.key_reference
        ).exclude(pk=self.pk).exists()

    def signing_key(self):
        """
        Return a private key object to sign with.

        For external keys this signs remotely; the key itself is never loaded.
        """
        from core.signing import SigningError, get_backend

        if self.has_external_key:
            from cryptography import x509
            # A CA still waiting for its certificate has only a CSR to read from.
            if self.certificate_pem:
                public_key = x509.load_pem_x509_certificate(self.certificate_pem.encode()).public_key()
            else:
                public_key = x509.load_pem_x509_csr(self.csr_pem.encode()).public_key()
            return get_backend(self.key_backend).private_key(self.key_reference, public_key)

        if not self.private_key_pem_encrypted:
            raise SigningError(f"CA '{self.name}' has no private key")
        try:
            return serialization.load_pem_private_key(self.get_private_key().encode(), password=None)
        except Exception as exc:
            raise SigningError(f"Could not load the private key for CA '{self.name}': {type(exc).__name__}")

    @property
    def depth(self) -> int:
        """Return the depth in the CA hierarchy (root = 0)."""
        if self.parent is None:
            return 0
        return self.parent.depth + 1

    def get_chain(self) -> list['CertificateAuthority']:
        """Return the full certificate chain from this CA up to root."""
        chain = [self]
        current = self
        while current.parent:
            chain.append(current.parent)
            current = current.parent
        return chain

    def get_chain_pem(self) -> str:
        """Return concatenated PEM certificates for the full chain."""
        return '\n'.join(ca.certificate_pem for ca in self.get_chain() if ca.certificate_pem)

    def remove_private_key(self, user: User) -> str:
        """
        Remove and return the private key for air-gapping.

        Args:
            user: User performing the operation

        Returns:
            The plaintext private key (for download)

        Raises:
            ValueError: If no private key exists
        """
        if self.has_external_key:
            raise ValueError("The private key is held in an HSM or KMS; disable it there instead")
        if not self.private_key_pem_encrypted:
            raise ValueError("No private key to remove")

        private_key = self.get_private_key()
        self.private_key_pem_encrypted = ''
        self.status = CAStatus.AIR_GAPPED
        self.key_removed_at = timezone.now()
        self.key_removed_by = user
        self.save()
        return private_key

    def restore_private_key(self, private_key: str, user: User) -> None:
        """
        Restore a private key (for signing new intermediates).

        Args:
            private_key: The plaintext private key PEM
            user: User performing the operation

        Raises:
            ValueError: If key doesn't match certificate
        """
        # Validate the key matches the certificate's public key
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        from cryptography import x509

        try:
            loaded_key = load_pem_private_key(private_key.encode(), password=None)
            cert = x509.load_pem_x509_certificate(self.certificate_pem.encode())

            # Compare public keys
            key_public = loaded_key.public_key()
            cert_public = cert.public_key()

            # Serialize both to compare
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            key_pub_bytes = key_public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            cert_pub_bytes = cert_public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

            if key_pub_bytes != cert_pub_bytes:
                raise ValueError("Private key does not match certificate")

        except Exception as e:
            if "does not match" in str(e):
                raise
            raise ValueError(f"Invalid private key: {e}")

        self.set_private_key(private_key)
        self.status = CAStatus.ACTIVE
        self.key_removed_at = None
        self.key_removed_by = None
        self.save()

    @property
    def crl_url(self) -> str:
        """Where clients can fetch this CA's CRL, as written into the certificates it issues."""
        if not settings.CRL_BASE_URL:
            return ''
        return f'{settings.CRL_BASE_URL}/ca/{self.id}/crl/'

    @property
    def crl_cache_valid(self) -> bool:
        """Check if the cached CRL is still valid."""
        if not self.crl_pem or not self.crl_generated_at:
            return False
        # CRL is cached for 6 hours
        cache_duration = timezone.timedelta(hours=6)
        return timezone.now() < self.crl_generated_at + cache_duration

    def refresh_crl(self, force: bool = False) -> None:
        """
        Generate a new CRL using the cryptography library.

        Args:
            force: If True, refresh even if cache is valid
        """
        if not force and self.crl_cache_valid:
            return

        from cryptography import x509
        from core.signing.base import signing_hash
        from core.signing.issuer import authority_key_identifier
        from datetime import datetime, timedelta
        import datetime as dt

        ca_cert = x509.load_pem_x509_certificate(self.certificate_pem.encode())
        ca_key = self.signing_key()
        # Read again: this object may have been loaded before another request issued a CRL.
        self.refresh_from_db(fields=['crl_number'])
        number = self.crl_number + 1

        # Build CRL
        now = datetime.now(dt.timezone.utc)
        next_update = now + timedelta(hours=24)

        builder = x509.CertificateRevocationListBuilder()
        builder = builder.issuer_name(ca_cert.subject)
        builder = builder.last_update(now)
        builder = builder.next_update(next_update)
        # Both are required of a CA by RFC 5280, and Windows will not use a CRL without them:
        # the number tells a client which of two lists is newer, and the identifier says
        # which key signed it.
        builder = builder.add_extension(x509.CRLNumber(number), critical=False)
        builder = builder.add_extension(authority_key_identifier(ca_cert), critical=False)

        # Add all revoked certificates
        from core.models import Certificate, CertificateStatus
        revoked_certs = Certificate.objects.filter(
            ca=self,
            status=CertificateStatus.REVOKED
        ).exclude(serial_number='')

        for cert in revoked_certs:
            try:
                serial = int(cert.serial_number, 16)
                revoked = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(serial)
                    .revocation_date(cert.revoked_at)
                )
                # "Unspecified" is written by leaving the reason out.
                reason = REVOCATION_REASON_FLAGS.get(cert.revocation_reason)
                if reason is not None:
                    revoked = revoked.add_extension(x509.CRLReason(reason), critical=False)
                builder = builder.add_revoked_certificate(revoked.build())
            except (ValueError, TypeError):
                # Skip certificates with invalid serial numbers
                continue

        # Sign the CRL
        crl = builder.sign(ca_key, signing_hash(ca_key.public_key()))

        # Store in both formats
        self.crl_pem = crl.public_bytes(serialization.Encoding.PEM).decode()
        self.crl_der = crl.public_bytes(serialization.Encoding.DER)
        self.crl_generated_at = timezone.now()
        self.crl_next_update = next_update
        self.crl_number = number
        self.save(update_fields=['crl_pem', 'crl_der', 'crl_generated_at', 'crl_next_update', 'crl_number'])


class Certificate(models.Model):
    """
    Individual certificate issued by the CA.

    Supports both server-side key generation and CSR-based issuance.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    ca = models.ForeignKey(
        CertificateAuthority,
        on_delete=models.PROTECT,
        related_name='certificates'
    )

    # Certificate type
    type = models.CharField(
        max_length=20,
        choices=CertificateType.choices,
        default=CertificateType.SERVER_TLS
    )

    # Subject information
    common_name = models.CharField(max_length=255)
    organization = models.CharField(max_length=255, blank=True)

    # Subject Alternative Names (SANs)
    san_dns_names = models.JSONField(default=list, blank=True)
    san_ip_addresses = models.JSONField(default=list, blank=True)
    san_email_addresses = models.JSONField(default=list, blank=True)

    # Key configuration
    key_algorithm = models.CharField(
        max_length=10,
        choices=KeyAlgorithm.choices,
        default=KeyAlgorithm.RSA
    )
    key_size = models.IntegerField(default=2048)
    validity_days = models.IntegerField(default=365)

    # Certificate data
    certificate_pem = models.TextField(blank=True)
    private_key_pem_encrypted = models.TextField(
        blank=True,
        help_text="Only stored for server-generated keys"
    )
    public_key_pem = models.TextField(blank=True)
    csr_pem = models.TextField(blank=True, help_text="Original CSR if user-submitted")
    serial_number = models.CharField(max_length=255, blank=True)

    # Validity dates
    not_before = models.DateTimeField(null=True, blank=True)
    not_after = models.DateTimeField(null=True, blank=True)

    # Status and revocation
    status = models.CharField(
        max_length=20,
        choices=CertificateStatus.choices,
        default=CertificateStatus.ACTIVE
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    revocation_reason = models.CharField(
        max_length=30,
        choices=RevocationReason.choices,
        blank=True
    )

    # Archive status
    is_archived = models.BooleanField(
        default=False,
        help_text="Whether this certificate has been archived"
    )
    archived_at = models.DateTimeField(null=True, blank=True)
    archived_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='archived_certificates',
        help_text="User who archived this certificate"
    )

    # Renewal tracking
    renewed_from = models.ForeignKey(
        'self',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='renewals',
        help_text="The certificate that this one renews (if this is a renewal)"
    )

    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='created_certificates'
    )

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.common_name} ({self.get_type_display()})"

    def set_private_key(self, plaintext_key: str) -> None:
        """Encrypt and store the private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.private_key_pem_encrypted = f.encrypt(plaintext_key.encode()).decode()

    def get_private_key(self) -> str:
        """Decrypt and return the private key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not self.private_key_pem_encrypted:
            return ""
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.private_key_pem_encrypted.encode()).decode()

    @property
    def has_private_key(self) -> bool:
        """Check if private key is stored (server-generated)."""
        return bool(self.private_key_pem_encrypted)

    @property
    def is_expired(self) -> bool:
        """Check if the certificate has expired."""
        if not self.not_after:
            return False
        return timezone.now() > self.not_after

    @property
    def days_until_expiry(self) -> int | None:
        """Days until certificate expires."""
        if not self.not_after:
            return None
        delta = self.not_after - timezone.now()
        return max(0, delta.days)

    @property
    def is_expiring_soon(self) -> bool:
        """Check if certificate expires within 30 days."""
        days = self.days_until_expiry
        return days is not None and days <= 30

    @property
    def is_renewal(self) -> bool:
        """Check if this certificate is a renewal of another certificate."""
        return self.renewed_from is not None

    @property
    def has_been_renewed(self) -> bool:
        """Check if this certificate has been renewed by another certificate."""
        return self.renewals.exists()

    def get_chain_pem(self) -> str:
        """Return full certificate chain: cert → intermediate(s) → root."""
        chain_parts = [self.certificate_pem]
        chain_parts.append(self.ca.get_chain_pem())
        return '\n'.join(part for part in chain_parts if part)

    def get_server_chain_pem(self) -> str:
        """Return cert → intermediate(s), without the root, as servers should send it."""
        intermediates = self.ca.get_chain()[:-1]
        return '\n'.join([self.certificate_pem, *(ca.certificate_pem for ca in intermediates)])

    def revoke(self, reason: str = RevocationReason.UNSPECIFIED) -> None:
        """Mark the certificate as revoked."""
        self.status = CertificateStatus.REVOKED
        self.revoked_at = timezone.now()
        self.revocation_reason = reason
        self.save(update_fields=['status', 'revoked_at', 'revocation_reason'])

    def archive(self, user: User) -> None:
        """
        Archive the certificate (only revoked certificates can be archived).

        Args:
            user: User performing the archive operation

        Raises:
            ValueError: If certificate is not revoked
        """
        if self.status != CertificateStatus.REVOKED:
            raise ValueError("Only revoked certificates can be archived")

        self.is_archived = True
        self.archived_at = timezone.now()
        self.archived_by = user
        self.save(update_fields=['is_archived', 'archived_at', 'archived_by'])

    def unarchive(self) -> None:
        """Unarchive the certificate."""
        self.is_archived = False
        self.archived_at = None
        self.archived_by = None
        self.save(update_fields=['is_archived', 'archived_at', 'archived_by'])


class PendingCertificateRequest(models.Model):
    """
    Certificate signing request awaiting approval.

    Certificate Requesters submit CSRs that must be approved by Certificate Managers,
    Administrators, or Super Admins before being issued as certificates.
    """

    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending Approval'
        APPROVED = 'approved', 'Approved'
        REJECTED = 'rejected', 'Rejected'
        ISSUED = 'issued', 'Issued'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    ca = models.ForeignKey(
        CertificateAuthority,
        on_delete=models.PROTECT,
        related_name='pending_requests',
        help_text="CA that will sign this certificate"
    )
    requested_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='certificate_requests',
        help_text="User who requested the certificate"
    )

    # Certificate type
    type = models.CharField(
        max_length=20,
        choices=CertificateType.choices,
        default=CertificateType.SERVER_TLS,
        help_text="Type of certificate requested"
    )

    # Subject information
    common_name = models.CharField(max_length=255)
    organization = models.CharField(max_length=255, blank=True)

    # Subject Alternative Names (SANs)
    san_dns_names = models.JSONField(
        default=list,
        blank=True,
        help_text="DNS names to include in certificate"
    )
    san_ip_addresses = models.JSONField(
        default=list,
        blank=True,
        help_text="IP addresses to include in certificate"
    )
    san_email_addresses = models.JSONField(
        default=list,
        blank=True,
        help_text="Email addresses to include in certificate"
    )

    # Key configuration
    key_algorithm = models.CharField(
        max_length=10,
        choices=KeyAlgorithm.choices,
        default=KeyAlgorithm.RSA
    )
    key_size = models.IntegerField(
        default=2048,
        help_text="Key size in bits"
    )
    validity_days = models.IntegerField(
        default=365,
        help_text="Requested certificate validity in days"
    )

    # CSR data
    csr_pem = models.TextField(help_text="Certificate Signing Request in PEM format")

    # Request metadata
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True
    )
    requested_at = models.DateTimeField(auto_now_add=True, db_index=True)

    # Review tracking
    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_requests',
        help_text="User who approved or rejected the request"
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)

    # For rejections
    rejection_reason = models.TextField(
        blank=True,
        help_text="Reason for rejection (if rejected)"
    )

    # Link to issued certificate (if approved and issued)
    issued_certificate = models.ForeignKey(
        Certificate,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='source_request',
        help_text="Certificate that was issued from this request"
    )

    class Meta:
        ordering = ['-requested_at']
        verbose_name = "Pending Certificate Request"
        verbose_name_plural = "Pending Certificate Requests"

    def __str__(self):
        return f"{self.common_name} ({self.get_status_display()}) - requested by {self.requested_by.username}"

    @property
    def is_pending(self) -> bool:
        """Check if request is awaiting approval."""
        return self.status == self.Status.PENDING

    @property
    def is_approved(self) -> bool:
        """Check if request was approved."""
        return self.status == self.Status.APPROVED

    @property
    def is_rejected(self) -> bool:
        """Check if request was rejected."""
        return self.status == self.Status.REJECTED

    @property
    def is_issued(self) -> bool:
        """Check if certificate was issued."""
        return self.status == self.Status.ISSUED

    def approve(self, reviewer: User) -> None:
        """Mark request as approved."""
        self.status = self.Status.APPROVED
        self.reviewed_by = reviewer
        self.reviewed_at = timezone.now()
        self.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])

    def reject(self, reviewer: User, reason: str) -> None:
        """Mark request as rejected."""
        self.status = self.Status.REJECTED
        self.reviewed_by = reviewer
        self.reviewed_at = timezone.now()
        self.rejection_reason = reason
        self.save(update_fields=['status', 'reviewed_by', 'reviewed_at', 'rejection_reason'])

    def mark_issued(self, certificate: Certificate) -> None:
        """Mark request as issued with the resulting certificate."""
        self.status = self.Status.ISSUED
        self.issued_certificate = certificate
        self.save(update_fields=['status', 'issued_certificate'])


class AuditLog(models.Model):
    """
    Immutable audit log for all certificate operations.

    Records who did what, when, and from where.
    """

    class Action(models.TextChoices):
        CA_CREATED = 'ca_created', 'CA Created'
        CA_UPDATED = 'ca_updated', 'CA Updated'
        INTERMEDIATE_CA_CREATED = 'intermediate_created', 'Intermediate CA Created'
        CA_KEY_EXPORTED = 'ca_key_exported', 'CA Key Exported'
        CA_KEY_REMOVED = 'ca_key_removed', 'CA Key Removed (Air-Gapped)'
        CA_KEY_RESTORED = 'ca_key_restored', 'CA Key Restored'
        CA_CSR_GENERATED = 'ca_csr_generated', 'CA CSR Generated'
        CA_CERT_IMPORTED = 'ca_cert_imported', 'CA Certificate Imported'
        CA_DELETED = 'ca_deleted', 'CA Deleted'
        CERT_ISSUED = 'cert_issued', 'Certificate Issued'
        CERT_REVOKED = 'cert_revoked', 'Certificate Revoked'
        CERT_RENEWED = 'cert_renewed', 'Certificate Renewed'
        CERT_ARCHIVED = 'cert_archived', 'Certificate Archived'
        CERT_UNARCHIVED = 'cert_unarchived', 'Certificate Unarchived'
        CERT_DOWNLOADED = 'cert_downloaded', 'Certificate Downloaded'
        USER_LOGIN = 'user_login', 'User Login'
        USER_LOGIN_FAILED = 'user_login_failed', 'User Login Failed'
        USER_LOGIN_BLOCKED = 'user_login_blocked', 'User Login Blocked (Throttled)'
        API_KEY_AUTH_FAILED = 'api_key_auth_failed', 'API Key Authentication Failed'
        USER_LOGOUT = 'user_logout', 'User Logout'
        BACKUP_CREATED = 'backup_created', 'Backup Created'
        BACKUP_RESTORED = 'backup_restored', 'Backup Restored'
        # RBAC actions
        USER_CREATED = 'user_created', 'User Created'
        USER_UPDATED = 'user_updated', 'User Updated'
        USER_DELETED = 'user_deleted', 'User Deleted'
        USER_ROLE_CHANGED = 'user_role_changed', 'User Role Changed'
        # Certificate request approval actions
        CERT_REQUEST_SUBMITTED = 'cert_request_submitted', 'Certificate Request Submitted'
        CERT_REQUEST_APPROVED = 'cert_request_approved', 'Certificate Request Approved'
        CERT_REQUEST_REJECTED = 'cert_request_rejected', 'Certificate Request Rejected'
        # API key actions
        API_KEY_CREATED = 'api_key_created', 'API Key Created'
        API_KEY_DELETED = 'api_key_deleted', 'API Key Deleted'
        KEY_STORAGE_CHANGED = 'key_storage_changed', 'CA Key Storage Settings Changed'
        # ACME
        ACME_SETTINGS_CHANGED = 'acme_settings_changed', 'ACME Settings Changed'
        ACME_KEY_CREATED = 'acme_key_created', 'ACME Enrollment Key Created'
        ACME_KEY_REVOKED = 'acme_key_revoked', 'ACME Enrollment Key Revoked'
        ACME_ACCOUNT_CREATED = 'acme_account_created', 'ACME Client Registered'
        ACME_ACCOUNT_DEACTIVATED = 'acme_account_deactivated', 'ACME Client Deactivated'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs'
    )
    action = models.CharField(max_length=30, choices=Action.choices, db_index=True)
    resource_type = models.CharField(max_length=50, db_index=True)
    resource_id = models.UUIDField(null=True, blank=True)
    resource_name = models.CharField(max_length=255, blank=True)
    details = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ['-timestamp']
        verbose_name = "Audit Log"
        verbose_name_plural = "Audit Logs"

    def __str__(self):
        return f"{self.timestamp} - {self.get_action_display()} by {self.user}"

    @classmethod
    def log(
        cls,
        action: str,
        resource_type: str,
        resource_id: uuid.UUID | None = None,
        resource_name: str = "",
        user: User | None = None,
        details: dict | None = None,
        ip_address: str | None = None,
        user_agent: str = ""
    ) -> "AuditLog":
        """Create an audit log entry."""
        return cls.objects.create(
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            user=user,
            details=details or {},
            ip_address=ip_address,
            user_agent=user_agent
        )


class AppSettings(models.Model):
    """
    Application settings stored in the database.

    Singleton model - only one instance should exist.
    These settings override environment variables when set.
    """

    # Email Configuration
    email_enabled = models.BooleanField(
        default=False,
        help_text="Enable email notifications"
    )

    EMAIL_BACKEND_SMTP = 'smtp'
    EMAIL_BACKEND_SENDGRID = 'sendgrid'
    EMAIL_BACKEND_MAILGUN = 'mailgun'
    EMAIL_BACKEND_SES = 'ses'

    EMAIL_BACKEND_CHOICES = [
        (EMAIL_BACKEND_SMTP, 'SMTP'),
        (EMAIL_BACKEND_SENDGRID, 'SendGrid API'),
        (EMAIL_BACKEND_MAILGUN, 'Mailgun API'),
        (EMAIL_BACKEND_SES, 'AWS SES'),
    ]

    email_backend = models.CharField(
        max_length=20,
        choices=EMAIL_BACKEND_CHOICES,
        default=EMAIL_BACKEND_SMTP,
        help_text="Email service to use"
    )

    # From address
    email_from_address = models.EmailField(
        blank=True,
        default='',
        help_text="Email address to send notifications from (e.g., pki@example.com)"
    )
    email_from_name = models.CharField(
        max_length=255,
        blank=True,
        default='PEMLY PKI',
        help_text="Display name for emails"
    )

    # SMTP Settings
    smtp_host = models.CharField(
        max_length=255,
        blank=True,
        default='',
        help_text="SMTP server hostname"
    )
    smtp_port = models.PositiveIntegerField(
        default=587,
        help_text="SMTP server port (usually 587 for TLS, 465 for SSL)"
    )
    smtp_username = models.CharField(
        max_length=255,
        blank=True,
        default='',
        help_text="SMTP authentication username"
    )
    smtp_password_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted SMTP password"
    )
    smtp_use_tls = models.BooleanField(
        default=True,
        help_text="Use TLS encryption"
    )
    smtp_use_ssl = models.BooleanField(
        default=False,
        help_text="Use SSL encryption"
    )

    # SendGrid Settings
    sendgrid_api_key_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted SendGrid API key"
    )

    # Mailgun Settings
    mailgun_api_key_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted Mailgun API key"
    )
    mailgun_domain = models.CharField(
        max_length=255,
        blank=True,
        default='',
        help_text="Mailgun domain (e.g., mg.example.com)"
    )
    mailgun_region = models.CharField(
        max_length=10,
        choices=[('us', 'US'), ('eu', 'EU')],
        default='us',
        help_text="Mailgun region"
    )

    # AWS SES Settings
    ses_access_key_id_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted AWS access key ID"
    )
    ses_secret_access_key_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted AWS secret access key"
    )
    ses_region = models.CharField(
        max_length=50,
        blank=True,
        default='us-east-1',
        help_text="AWS region (e.g., us-east-1)"
    )

    # Notification Settings
    notify_on_request_submitted = models.BooleanField(
        default=True,
        help_text="Notify managers when new certificate request is submitted"
    )
    notify_on_request_approved = models.BooleanField(
        default=True,
        help_text="Notify requester when their request is approved"
    )
    notify_on_request_rejected = models.BooleanField(
        default=True,
        help_text="Notify requester when their request is rejected"
    )
    notify_on_certificate_revoked = models.BooleanField(
        default=True,
        help_text="Notify certificate owner when their certificate is revoked"
    )
    notify_expiration_warnings = models.BooleanField(
        default=True,
        help_text="Send certificate expiration warnings"
    )
    expiration_warning_days = models.JSONField(
        default=list,
        blank=True,
        help_text="Days before expiration to send warnings (e.g., [30, 14, 7])"
    )

    # AWS KMS, for CA keys. Ignored when PEMLY_AWS_KMS_REGION is set.
    kms_region = models.CharField(
        max_length=50,
        blank=True,
        default='',
        help_text="AWS region of the CA keys; blank turns AWS KMS off"
    )
    kms_access_key_id = models.CharField(
        max_length=128,
        blank=True,
        default='',
        help_text="AWS access key ID; blank uses the server's own AWS role"
    )
    kms_secret_access_key_encrypted = models.TextField(
        blank=True,
        default='',
        help_text="Encrypted AWS secret access key"
    )

    # Metadata
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Application Settings"
        verbose_name_plural = "Application Settings"

    def __str__(self):
        return "Application Settings"

    def save(self, *args, **kwargs):
        """Ensure only one instance exists."""
        self.pk = 1
        super().save(*args, **kwargs)

    # Email credential encryption/decryption methods

    def set_smtp_password(self, plaintext: str) -> None:
        """Encrypt and store SMTP password."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not plaintext:
            self.smtp_password_encrypted = ''
            return
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.smtp_password_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_smtp_password(self) -> str:
        """Decrypt and return SMTP password."""
        if not self.smtp_password_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.smtp_password_encrypted.encode()).decode()

    def set_sendgrid_api_key(self, plaintext: str) -> None:
        """Encrypt and store SendGrid API key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not plaintext:
            self.sendgrid_api_key_encrypted = ''
            return
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.sendgrid_api_key_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_sendgrid_api_key(self) -> str:
        """Decrypt and return SendGrid API key."""
        if not self.sendgrid_api_key_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.sendgrid_api_key_encrypted.encode()).decode()

    def set_mailgun_api_key(self, plaintext: str) -> None:
        """Encrypt and store Mailgun API key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not plaintext:
            self.mailgun_api_key_encrypted = ''
            return
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.mailgun_api_key_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_mailgun_api_key(self) -> str:
        """Decrypt and return Mailgun API key."""
        if not self.mailgun_api_key_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.mailgun_api_key_encrypted.encode()).decode()

    def set_ses_access_key_id(self, plaintext: str) -> None:
        """Encrypt and store AWS SES access key ID."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not plaintext:
            self.ses_access_key_id_encrypted = ''
            return
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.ses_access_key_id_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_ses_access_key_id(self) -> str:
        """Decrypt and return AWS SES access key ID."""
        if not self.ses_access_key_id_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.ses_access_key_id_encrypted.encode()).decode()

    def set_ses_secret_access_key(self, plaintext: str) -> None:
        """Encrypt and store AWS SES secret access key."""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        if not plaintext:
            self.ses_secret_access_key_encrypted = ''
            return
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.ses_secret_access_key_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_ses_secret_access_key(self) -> str:
        """Decrypt and return AWS SES secret access key."""
        if not self.ses_secret_access_key_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.ses_secret_access_key_encrypted.encode()).decode()

    def set_kms_secret_access_key(self, plaintext: str) -> None:
        """Encrypt and store the AWS KMS secret access key."""
        if not plaintext:
            self.kms_secret_access_key_encrypted = ''
            return
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        self.kms_secret_access_key_encrypted = f.encrypt(plaintext.encode()).decode()

    def get_kms_secret_access_key(self) -> str:
        """Decrypt and return the AWS KMS secret access key."""
        if not self.kms_secret_access_key_encrypted:
            return ""
        if not settings.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_KEY not configured")
        f = Fernet(settings.ENCRYPTION_KEY.encode())
        return f.decrypt(self.kms_secret_access_key_encrypted.encode()).decode()

    @classmethod
    def get(cls) -> "AppSettings":
        """Get the settings instance, creating it if necessary."""
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj


class CertificateProfile(models.Model):
    """
    Pre-defined certificate templates for common use cases.

    Profiles speed up certificate issuance by pre-filling form fields
    with sensible defaults for specific use cases.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, help_text="Profile name")
    description = models.TextField(blank=True, help_text="Description of when to use this profile")

    # Whether this is a built-in profile (cannot be deleted)
    is_builtin = models.BooleanField(default=False)

    # Certificate defaults
    certificate_type = models.CharField(
        max_length=50,
        choices=CertificateType.choices,
        default=CertificateType.SERVER_TLS
    )
    validity_days = models.PositiveIntegerField(
        default=365,
        help_text="Default certificate validity in days"
    )

    # Key configuration defaults
    key_algorithm = models.CharField(
        max_length=10,
        choices=KeyAlgorithm.choices,
        default=KeyAlgorithm.RSA
    )
    key_size = models.PositiveIntegerField(
        default=2048,
        help_text="Key size in bits (RSA: 2048/4096, ECDSA: 256/384)"
    )

    # Optional organization default
    organization = models.CharField(
        max_length=255,
        blank=True,
        help_text="Default organization (leave empty to inherit from CA)"
    )

    # Metadata
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='certificate_profiles'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['is_builtin', 'name']

    def __str__(self):
        return self.name

    @classmethod
    def get_builtin_profiles(cls):
        """Return queryset of built-in profiles."""
        return cls.objects.filter(is_builtin=True)

    @classmethod
    def get_user_profiles(cls):
        """Return queryset of user-created profiles."""
        return cls.objects.filter(is_builtin=False)


class ExpirationWarningLog(models.Model):
    """
    Track which expiration warnings have been sent to avoid duplicates.

    Each certificate can have multiple warnings (30-day, 14-day, 7-day).
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    certificate = models.ForeignKey(
        Certificate,
        on_delete=models.CASCADE,
        related_name='expiration_warnings'
    )
    warning_threshold = models.IntegerField(
        help_text="Days before expiration when this warning was sent"
    )
    sent_at = models.DateTimeField(auto_now_add=True)
    sent_to = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name='received_expiration_warnings'
    )

    class Meta:
        ordering = ['-sent_at']
        unique_together = [('certificate', 'warning_threshold')]
        verbose_name = "Expiration Warning Log"
        verbose_name_plural = "Expiration Warning Logs"

    def __str__(self):
        return f"{self.certificate.common_name} - {self.warning_threshold} day warning"


class APIKey(models.Model):
    """
    API keys for programmatic access to the REST API.

    Keys are hashed before storage for security. The plaintext key is only
    shown once during creation.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(
        max_length=255,
        help_text="Descriptive name for this API key"
    )
    prefix = models.CharField(
        max_length=8,
        unique=True,
        editable=False,
        help_text="Short prefix for key identification (visible)"
    )
    hashed_key = models.CharField(
        max_length=128,
        editable=False,
        help_text="Hashed API key for secure storage"
    )
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='api_keys',
        help_text="User associated with this API key"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Whether this API key is currently active"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Optional expiration date for this key"
    )

    class Meta:
        ordering = ['-created_at']
        verbose_name = "API Key"
        verbose_name_plural = "API Keys"

    def __str__(self):
        return f"{self.name} ({self.prefix}...)"

    @property
    def is_valid(self):
        """Check if the API key is currently valid."""
        if not self.is_active:
            return False
        if self.expires_at and self.expires_at < timezone.now():
            return False
        return True

    def mark_used(self):
        """Update the last_used_at timestamp."""
        self.last_used_at = timezone.now()
        self.save(update_fields=['last_used_at'])
