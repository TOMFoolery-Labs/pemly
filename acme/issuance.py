"""Turning a finished order into a certificate."""

from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from core.models import AuditLog, Certificate, CertificateStatus, CertificateType
from core.signing import SigningError, issuer as signer
from core.signing.base import describe_public_key
from core.utils import get_client_ip

from . import jose, policy
from .models import Order
from .protocol import AcmeError


def _public_bytes(key) -> bytes:
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def load_csr(order: Order, encoded) -> x509.CertificateSigningRequest:
    """Parse the certificate request, and check that it asks for exactly what was ordered."""
    try:
        csr = x509.load_der_x509_csr(jose.b64decode(encoded))
        if not csr.is_signature_valid:
            raise ValueError("its signature does not match its key")
        algorithm, size = describe_public_key(csr.public_key())
    except (ValueError, TypeError, SigningError) as exc:
        raise AcmeError('badCSR', f"The certificate request is not acceptable: {exc}")
    if algorithm == 'rsa' and size < jose.MIN_RSA_BITS:
        raise AcmeError('badCSR', f"RSA keys must be at least {jose.MIN_RSA_BITS} bits")
    # Otherwise whoever holds the account key could also impersonate the server.
    if _public_bytes(csr.public_key()) == _public_bytes(jose.load_jwk(order.account.jwk)):
        raise AcmeError('badCSR', "The certificate must not use the account's key")

    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = []
    except ValueError as exc:
        raise AcmeError('badCSR', f"The certificate request has invalid extensions: {exc}")
    if any(not isinstance(name, x509.DNSName) for name in san):
        raise AcmeError('badCSR', "Only DNS names are supported")
    try:
        names = {policy.normalise(name.value) for name in san}
        common_names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        names.update(policy.normalise(attribute.value) for attribute in common_names)
    except policy.InvalidName as exc:
        raise AcmeError('badCSR', str(exc))
    if names != set(order.identifiers):
        raise AcmeError('badCSR', "The certificate request must name exactly the names in the order")
    return csr


def issue(request, order: Order, csr: x509.CertificateSigningRequest) -> Certificate:
    """
    Sign and record the certificate for an order that is ready.

    Only the public key comes from the request. The names are the ones that were checked,
    and everything else is decided here.
    """
    account = order.account
    issuer, ca = account.issuer, account.issuer.ca
    names = order.identifiers
    common_name = next(name for name in names if len(name) <= policy.MAX_COMMON_NAME)
    algorithm, size = describe_public_key(csr.public_key())

    certificate_pem = signer.sign_csr(
        ca,
        csr.public_bytes(Encoding.PEM).decode(),
        profile='server_tls',
        validity=timedelta(days=issuer.validity_days),
        hosts=names,
        ocsp_url=ca.ocsp_responder_url if ca.has_ocsp_responder else None,
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]),
    )
    parsed = x509.load_pem_x509_certificate(certificate_pem.encode())

    # The certificate this one replaces, if the same client had one for the same names.
    previous = next((
        candidate for candidate in Certificate.objects.filter(
            acme_orders__account=account, status=CertificateStatus.ACTIVE,
        ).order_by('-created_at')[:50]
        if sorted(candidate.san_dns_names) == sorted(names)
    ), None)

    certificate = Certificate.objects.create(
        ca=ca,
        type=CertificateType.SERVER_TLS,
        common_name=common_name,
        san_dns_names=names,
        key_algorithm=algorithm,
        key_size=size,
        validity_days=issuer.validity_days,
        certificate_pem=certificate_pem,
        csr_pem=csr.public_bytes(Encoding.PEM).decode(),
        serial_number=format(parsed.serial_number, 'x'),
        not_before=parsed.not_valid_before_utc,
        not_after=parsed.not_valid_after_utc,
        status=CertificateStatus.ACTIVE,
        renewed_from=previous,
        created_by=account.key.created_by,
    )
    AuditLog.log(
        action=AuditLog.Action.CERT_RENEWED if previous else AuditLog.Action.CERT_ISSUED,
        resource_type='certificate',
        resource_id=certificate.id,
        resource_name=certificate.common_name,
        details={
            'generation_method': 'acme',
            'acme_account': str(account.id),
            'enrollment_key': account.key.name,
            'san_dns_names': names,
            'validity_days': issuer.validity_days,
            'signing_ca': ca.name,
            'signing_ca_id': str(ca.id),
            **({'renewed_from': str(previous.id)} if previous else {}),
        },
        ip_address=get_client_ip(request),
        user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
    )
    return certificate
