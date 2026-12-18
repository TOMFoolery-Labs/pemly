"""
Building and signing certificates.

tests/signing/test_cfssl_parity.py compares the profiles with certificates issued by
earlier versions. Change one deliberately, not by accident: clients already depend on
these extensions.
"""

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from .base import SigningError, curve_for_size, signing_hash, validate_key_spec

# Tolerates clients whose clocks run slightly behind ours.
BACKDATE = timedelta(minutes=5)


@dataclass(frozen=True)
class Profile:
    extended_key_usage: tuple = ()
    key_encipherment: bool = True


PROFILES = {
    'default': Profile((ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH)),
    'server_tls': Profile((ExtendedKeyUsageOID.SERVER_AUTH,)),
    'client_auth': Profile((ExtendedKeyUsageOID.CLIENT_AUTH,)),
    'email_protection': Profile((ExtendedKeyUsageOID.EMAIL_PROTECTION,)),
    'document_signing': Profile(key_encipherment=False),
    # Certificates issued under this profile by earlier versions lack the smart card
    # usage and carry clientAuth alone.
    'user_authentication': Profile(
        (ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SMARTCARD_LOGON)
    ),
}


def generate_private_key(algorithm: str, size: int):
    validate_key_spec(algorithm, size)
    if algorithm == 'rsa':
        return rsa.generate_private_key(public_exponent=65537, key_size=size)
    return ec.generate_private_key(curve_for_size(size))


def private_key_to_pem(key) -> str:
    # PKCS#1 / SEC1, as in earlier versions, so downloads do not change format.
    return key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()).decode()


def build_subject(
    common_name: str,
    organization: str = '',
    organizational_unit: str = '',
    country: str = '',
    state: str = '',
    locality: str = '',
) -> x509.Name:
    parts = [
        (NameOID.COUNTRY_NAME, country),
        (NameOID.ORGANIZATION_NAME, organization),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        (NameOID.LOCALITY_NAME, locality),
        (NameOID.STATE_OR_PROVINCE_NAME, state),
        (NameOID.COMMON_NAME, common_name),
    ]
    try:
        return x509.Name([x509.NameAttribute(oid, value) for oid, value in parts if value])
    except ValueError as exc:
        raise SigningError(f"Invalid certificate subject: {exc}")


def build_san(hosts: list[str]) -> x509.SubjectAlternativeName | None:
    """Sort hosts into DNS names, email addresses, IP addresses and URIs."""
    dns, emails, ips, uris = [], [], [], []
    for host in dict.fromkeys(h.strip() for h in hosts):
        if not host:
            continue
        try:
            try:
                ips.append(x509.IPAddress(ipaddress.ip_address(host)))
                continue
            except ValueError:
                pass
            if '://' in host:
                uris.append(x509.UniformResourceIdentifier(host))
            elif '@' in host:
                emails.append(x509.RFC822Name(host))
            else:
                dns.append(x509.DNSName(host))
        except ValueError as exc:
            raise SigningError(f"Invalid subject alternative name '{host}': {exc}")
    names = dns + emails + ips + uris
    return x509.SubjectAlternativeName(names) if names else None


def create_csr(key, subject: x509.Name, hosts: list[str] | None = None) -> str:
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    san = build_san(hosts or [])
    if san:
        builder = builder.add_extension(san, critical=False)
    return builder.sign(key, signing_hash(key.public_key())).public_bytes(Encoding.PEM).decode()


def load_csr(csr_pem: str) -> x509.CertificateSigningRequest:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        valid = csr.is_signature_valid
    except Exception as exc:
        raise SigningError(f"Invalid CSR: {exc}")
    if not valid:
        raise SigningError("Invalid CSR: the signature does not match its public key")
    return csr


def _key_usage(**enabled) -> x509.KeyUsage:
    usages = dict.fromkeys((
        'digital_signature', 'content_commitment', 'key_encipherment', 'data_encipherment',
        'key_agreement', 'key_cert_sign', 'crl_sign', 'encipher_only', 'decipher_only',
    ), False)
    return x509.KeyUsage(**{**usages, **enabled})


def _builder(subject, issuer, public_key, validity: timedelta) -> x509.CertificateBuilder:
    not_before = datetime.now(timezone.utc).replace(microsecond=0) - BACKDATE
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + validity)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def authority_key_identifier(ca_cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    # Copied from the CA certificate where possible: validators match on these bytes,
    # and a CA made elsewhere may not have derived them the way we would.
    try:
        ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
    except x509.ExtensionNotFound:
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())


def _sign(builder: x509.CertificateBuilder, key) -> str:
    try:
        return builder.sign(key, signing_hash(key.public_key())).public_bytes(Encoding.PEM).decode()
    except SigningError:
        raise
    except Exception as exc:
        raise SigningError(f"Signing failed: {exc}")


def create_root_certificate(key, subject: x509.Name, validity: timedelta) -> str:
    """Self-sign a root CA certificate."""
    builder = (
        _builder(subject, subject, key.public_key(), validity)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    return _sign(builder, key)


def _issued_by(ca, subject, public_key, validity):
    ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
    return (
        _builder(subject, ca_cert.subject, public_key, validity)
        .add_extension(authority_key_identifier(ca_cert), critical=False)
    )


def _revocation_pointers(builder, ca, ocsp_url: str | None = None):
    """Say where to find out whether the certificate has been revoked."""
    crl_url = getattr(ca, 'crl_url', '')
    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(crl_url)],
                    relative_name=None, reasons=None, crl_issuer=None,
                ),
            ]),
            critical=False,
        )
    if ocsp_url:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess([
                x509.AccessDescription(
                    AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp_url)
                ),
            ]),
            critical=False,
        )
    return builder


def sign_csr(
    ca,
    csr_pem: str,
    profile: str,
    validity: timedelta,
    hosts: list[str] | None = None,
    ocsp_url: str | None = None,
    subject: x509.Name | None = None,
) -> str:
    """
    Issue an end-entity certificate.

    Only the subject, public key and SANs are taken from the CSR: the subject only when
    `subject` is not given, and SANs only when `hosts` is not. Everything else it asks
    for is ignored, so a requester cannot ask for, say, a CA certificate.
    """
    settings = PROFILES.get(profile, PROFILES['default'])
    csr = load_csr(csr_pem)

    builder = (
        _issued_by(ca, subject or csr.subject, csr.public_key(), validity)
        .add_extension(
            _key_usage(digital_signature=True, key_encipherment=settings.key_encipherment),
            critical=True,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if settings.extended_key_usage:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(settings.extended_key_usage), critical=False
        )
    if hosts:
        san = build_san(hosts)
    else:
        san = _san_from_csr(csr)
    if san:
        builder = builder.add_extension(san, critical=False)
    builder = _revocation_pointers(builder, ca, ocsp_url)
    return _sign(builder, ca.signing_key())


def _san_from_csr(csr) -> x509.SubjectAlternativeName | None:
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    except ValueError as exc:
        raise SigningError(f"Invalid CSR extensions: {exc}")
    # Other name types (directory names, Microsoft UPNs) were never passed through.
    # A UPN in particular says who may log in, so it must not come from a requester.
    allowed = (x509.DNSName, x509.RFC822Name, x509.IPAddress, x509.UniformResourceIdentifier)
    names = [name for name in san if isinstance(name, allowed)]
    return x509.SubjectAlternativeName(names) if names else None


def sign_intermediate(ca, csr_pem: str, path_length: int, validity: timedelta) -> str:
    """Issue an intermediate CA certificate."""
    csr = load_csr(csr_pem)
    builder = (
        _issued_by(ca, csr.subject, csr.public_key(), validity)
        .add_extension(
            _key_usage(
                digital_signature=True, key_encipherment=True, key_cert_sign=True, crl_sign=True
            ),
            critical=True,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
    )
    # Its own status is the parent's to vouch for.
    ocsp_url = ca.ocsp_responder_url if getattr(ca, 'has_ocsp_responder', False) else None
    builder = _revocation_pointers(builder, ca, ocsp_url or None)
    return _sign(builder, ca.signing_key())


def sign_ocsp_responder(ca, csr_pem: str, validity: timedelta) -> str:
    """Issue a delegated OCSP responder certificate."""
    csr = load_csr(csr_pem)
    builder = (
        _issued_by(ca, csr.subject, csr.public_key(), validity)
        .add_extension(_key_usage(digital_signature=True), critical=True)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        # Without this, clients may try to check the responder with the responder.
        .add_extension(x509.OCSPNoCheck(), critical=False)
    )
    return _sign(builder, ca.signing_key())
