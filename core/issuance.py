"""
Issuing certificates for approved requests.
"""

from datetime import timedelta, timezone

from cryptography import x509

from core.models import CertificateType
from core.signing import issuer


def issue_certificate_from_csr(ca, csr_pem, cert_type=CertificateType.SERVER_TLS, validity_days=365):
    """
    Issue a certificate from a CSR using the specified CA.

    Args:
        ca: CertificateAuthority instance to sign with
        csr_pem: PEM-encoded CSR string
        cert_type: Type of certificate (server_tls, client_auth, etc.)
        validity_days: Certificate validity period in days

    Returns:
        Dictionary with:
        - certificate: PEM-encoded certificate
        - serial_number: Certificate serial number (hex string)
        - not_before: Certificate start date
        - not_after: Certificate expiration date

    Raises:
        ValueError: If CA cannot sign or CSR is invalid
        SigningError: If the CSR is invalid or signing fails
    """
    # Verify CA can sign
    if not ca.can_sign:
        raise ValueError(f"CA '{ca.name}' cannot sign certificates (may be expired or air-gapped)")

    # Map certificate type to signing profile
    profile_map = {
        CertificateType.SERVER_TLS: 'server_tls',
        CertificateType.CLIENT_AUTH: 'client_auth',
        CertificateType.EMAIL_PROTECTION: 'email_protection',
        CertificateType.DOCUMENT_SIGNING: 'document_signing',
        CertificateType.USER_AUTHENTICATION: 'user_authentication',
    }
    profile = profile_map.get(cert_type, 'default')

    cert_pem = issuer.sign_csr(
        ca,
        csr_pem,
        profile=profile,
        validity=timedelta(days=validity_days),
        ocsp_url=ca.ocsp_responder_url if ca.has_ocsp_responder else None,
    )
    cert = x509.load_pem_x509_certificate(cert_pem.encode())

    # Extract serial number and validity dates
    serial_number = format(cert.serial_number, 'x').upper()
    not_before = cert.not_valid_before_utc.replace(tzinfo=timezone.utc)
    not_after = cert.not_valid_after_utc.replace(tzinfo=timezone.utc)

    return {
        'certificate': cert_pem,
        'serial_number': serial_number,
        'not_before': not_before,
        'not_after': not_after,
    }
