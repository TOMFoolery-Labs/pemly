"""CA keys held in an HSM, reached through its PKCS#11 module."""

import secrets
import threading
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key
from django.conf import settings

from .base import KeyBackend, SigningError, curve_for_size

# DER prefixes of the DigestInfo structure that PKCS#1 v1.5 signs. Building it here
# and using the plain CKM_RSA_PKCS mechanism works on every HSM; the combined
# hash-and-sign mechanisms are optional and some modules leave them out.
_DIGEST_INFO = {
    'sha256': bytes.fromhex('3031300d060960864801650304020105000420'),
    'sha384': bytes.fromhex('3041300d060960864801650304020205000430'),
    'sha512': bytes.fromhex('3051300d060960864801650304020305000440'),
}


class Pkcs11Backend(KeyBackend):
    name = 'pkcs11'
    label = 'HSM (PKCS#11)'
    reference_help = 'CKA_ID of an existing key pair, in hex'

    def __init__(self):
        # Login state belongs to the process, not the session: a second login fails,
        # and closing the last session logs every thread out. One at a time is simple
        # and correct, and CA signing is nowhere near frequent enough to notice.
        self._lock = threading.Lock()

    def is_configured(self) -> bool:
        return bool(settings.PKCS11_MODULE and settings.PKCS11_TOKEN_LABEL)

    def _pin(self) -> str:
        if settings.PKCS11_PIN_FILE:
            try:
                return Path(settings.PKCS11_PIN_FILE).read_text().strip()
            except OSError as exc:
                raise SigningError(f"Cannot read the HSM PIN file: {exc.strerror}")
        return settings.PKCS11_PIN

    @contextmanager
    def _session(self, rw: bool = False):
        try:
            import pkcs11
        except ImportError:
            raise SigningError("The python-pkcs11 package is not installed")

        with self._lock:
            session = None
            try:
                token = pkcs11.lib(settings.PKCS11_MODULE).get_token(
                    token_label=settings.PKCS11_TOKEN_LABEL
                )
                session = token.open(rw=rw, user_pin=self._pin())
                yield session
            except SigningError:
                raise
            except (pkcs11.PKCS11Error, RuntimeError) as exc:
                detail = f': {exc}' if str(exc) else ''
                raise SigningError(f"HSM error ({type(exc).__name__}){detail}")
            finally:
                if session is not None:
                    try:
                        session.close()
                    except pkcs11.PKCS11Error:
                        pass

    @staticmethod
    def _key_id(reference: str) -> bytes:
        try:
            key_id = bytes.fromhex(reference.replace(':', '').strip())
        except ValueError:
            key_id = b''
        if not key_id:
            raise SigningError("An HSM key reference must be the key's CKA_ID in hex")
        return key_id

    def check(self) -> None:
        with self._session():
            pass

    def create_key(self, label: str, algorithm: str, size: int) -> str:
        from pkcs11 import Attribute, KeyType
        from pkcs11.util.ec import encode_named_curve_parameters

        key_id = secrets.token_bytes(16)
        options = {
            'id': key_id,
            'label': f'Pemly CA: {label}'[:64],
            'store': True,
            'public_template': {Attribute.VERIFY: True, Attribute.ENCRYPT: False, Attribute.WRAP: False},
            # Sign and nothing else. A key that could also unwrap or decrypt, or be
            # extracted, would defeat the point of keeping it in an HSM.
            'private_template': {
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False,
                Attribute.SIGN: True,
                Attribute.DECRYPT: False,
                Attribute.UNWRAP: False,
            },
        }
        with self._session(rw=True) as session:
            if algorithm == 'rsa':
                session.generate_keypair(KeyType.RSA, size, **options)
            else:
                curve = curve_for_size(size).name
                parameters = session.create_domain_parameters(
                    KeyType.EC,
                    {Attribute.EC_PARAMS: encode_named_curve_parameters(curve)},
                    local=True,
                )
                parameters.generate_keypair(**options)
        return key_id.hex()

    def resolve(self, reference: str):
        from pkcs11 import KeyType, ObjectClass
        from pkcs11.util.ec import encode_ec_public_key
        from pkcs11.util.rsa import encode_rsa_public_key
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

        key_id = self._key_id(reference)
        with self._session() as session:
            # Both halves: the public key is needed now, and finding out that the
            # private one is missing is better done here than at first signing.
            session.get_key(object_class=ObjectClass.PRIVATE_KEY, id=key_id)
            public = session.get_key(object_class=ObjectClass.PUBLIC_KEY, id=key_id)
            if public.key_type == KeyType.RSA:
                # PKCS#1, not SubjectPublicKeyInfo, so it is unpacked by hand.
                from asn1crypto.keys import RSAPublicKey
                parsed = RSAPublicKey.load(encode_rsa_public_key(public))
                public_key = RSAPublicNumbers(
                    parsed['public_exponent'].native, parsed['modulus'].native
                ).public_key()
            elif public.key_type == KeyType.EC:
                public_key = load_der_public_key(encode_ec_public_key(public))
            else:
                raise SigningError("Only RSA and ECDSA keys are supported")
        return key_id.hex(), public_key

    def sign_digest(self, reference, digest, algorithm, public_key) -> bytes:
        from pkcs11 import Mechanism, ObjectClass

        with self._session() as session:
            key = session.get_key(object_class=ObjectClass.PRIVATE_KEY, id=self._key_id(reference))
            if isinstance(public_key, rsa.RSAPublicKey):
                return bytes(key.sign(_DIGEST_INFO[algorithm.name] + digest, mechanism=Mechanism.RSA_PKCS))
            raw = bytes(key.sign(digest, mechanism=Mechanism.ECDSA))
        half = len(raw) // 2
        return encode_dss_signature(int.from_bytes(raw[:half], 'big'), int.from_bytes(raw[half:], 'big'))
