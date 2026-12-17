"""The interface an external key store implements, and the keys it hands out."""

from abc import ABC, abstractmethod
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed


class SigningError(Exception):
    """A key could not be used, or a certificate could not be issued."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


def validate_key_spec(algorithm: str, size: int) -> None:
    """Reject key types Pemly does not issue, such as a 256-bit RSA key."""
    if algorithm == 'rsa' and size in (2048, 3072, 4096, 8192):
        return
    if algorithm == 'ecdsa' and size in (256, 384, 521):
        return
    raise SigningError(f"Unsupported key: {algorithm.upper()} {size}-bit")


def curve_for_size(size: int) -> ec.EllipticCurve:
    return {256: ec.SECP256R1, 384: ec.SECP384R1, 521: ec.SECP521R1}[size]()


def describe_public_key(public_key) -> tuple[str, int]:
    """Return (algorithm, size) as stored on the CA model."""
    if isinstance(public_key, rsa.RSAPublicKey):
        spec = ('rsa', public_key.key_size)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        spec = ('ecdsa', public_key.curve.key_size)
    else:
        raise SigningError("Only RSA and ECDSA keys are supported")
    validate_key_spec(*spec)
    return spec


def signing_hash(public_key) -> hashes.HashAlgorithm:
    """The digest to sign with, matched to the strength of the signing key."""
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size >= 4096:
            return hashes.SHA512()
        if public_key.key_size >= 3072:
            return hashes.SHA384()
        return hashes.SHA256()
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        # KMS accepts exactly one digest per curve, so this is not just a preference.
        if public_key.curve.key_size > 384:
            return hashes.SHA512()
        if public_key.curve.key_size > 256:
            return hashes.SHA384()
        return hashes.SHA256()
    raise SigningError("Only RSA and ECDSA keys are supported")


class KeyBackend(ABC):
    """
    A store that holds CA private keys and signs with them, without releasing them.

    Implementations deal in references: opaque strings, saved on the CA, that
    identify one key in the store. They must raise SigningError for any failure and
    must never put credentials in its message.
    """

    name: str
    label: str
    reference_help: str = ''

    @abstractmethod
    def is_configured(self) -> bool:
        """Whether the deployment has supplied the settings this store needs."""

    @abstractmethod
    def check(self) -> None:
        """Raise SigningError if the store cannot be reached and logged in to."""

    @abstractmethod
    def create_key(self, label: str, algorithm: str, size: int) -> str:
        """Generate a non-exportable signing key and return its reference."""

    @abstractmethod
    def resolve(self, reference: str) -> tuple[str, object]:
        """Return (canonical reference, public key) for an existing key."""

    @abstractmethod
    def sign_digest(self, reference: str, digest: bytes, algorithm, public_key) -> bytes:
        """
        Sign a digest: PKCS#1 v1.5 for RSA, DER-encoded (r, s) for ECDSA.

        `algorithm` is the hash that produced the digest.
        """

    # Whether schedule_deletion works. Off unless the store leaves time to change your mind.
    can_schedule_deletion = False

    def schedule_deletion(self, reference: str) -> datetime:
        """Ask the store to delete a key later, and return when it will."""
        raise SigningError(f"{self.label} keys cannot be deleted from Pemly")

    def private_key(self, reference: str, public_key):
        """
        Return a private key object that signs through this store.

        The public key is passed in, normally from the CA certificate, so that
        loading a key costs no round trip.
        """
        if isinstance(public_key, rsa.RSAPublicKey):
            return RemoteRSAPrivateKey(self, reference, public_key)
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            return RemoteECPrivateKey(self, reference, public_key)
        raise SigningError("Only RSA and ECDSA keys are supported")


class _RemoteKey:
    """
    Behaviour shared by remote keys.

    cryptography's certificate, CSR and CRL builders accept any implementation of its
    private key interfaces and call sign() on it, which is what lets a key that never
    leaves an HSM go through the same issuing code as a local one.
    """

    def __init__(self, backend: KeyBackend, reference: str, public_key):
        self._backend = backend
        self._reference = reference
        self._public_key = public_key

    def public_key(self):
        return self._public_key

    @property
    def key_size(self) -> int:
        return self._public_key.key_size

    def _sign(self, data: bytes, algorithm) -> bytes:
        if isinstance(algorithm, Prehashed):
            raise SigningError("Prehashed input is not supported for external keys")
        hasher = hashes.Hash(algorithm)
        hasher.update(data)
        signature = self._backend.sign_digest(
            self._reference, hasher.finalize(), algorithm, self._public_key
        )
        # If the reference ever points at a different key, the store will sign quite
        # happily and the result will be a certificate that nothing can validate.
        try:
            self._verify(signature, data, algorithm)
        except InvalidSignature:
            raise SigningError(
                f"{self._backend.label} returned a signature that does not match the CA "
                "certificate. The key reference may point at the wrong key."
            )
        return signature

    def _not_exportable(self, *args, **kwargs):
        raise SigningError(f"The private key is held in {self._backend.label} and cannot be exported")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


class RemoteRSAPrivateKey(_RemoteKey, rsa.RSAPrivateKey):
    def sign(self, data, padding_, algorithm):
        if not isinstance(padding_, padding.PKCS1v15):
            raise SigningError("Only PKCS#1 v1.5 signatures are supported for external keys")
        return self._sign(data, algorithm)

    def _verify(self, signature, data, algorithm):
        self._public_key.verify(signature, data, padding.PKCS1v15(), algorithm)

    key_size = _RemoteKey.key_size
    public_key = _RemoteKey.public_key
    decrypt = _RemoteKey._not_exportable
    private_numbers = _RemoteKey._not_exportable
    private_bytes = _RemoteKey._not_exportable


class RemoteECPrivateKey(_RemoteKey, ec.EllipticCurvePrivateKey):
    def sign(self, data, signature_algorithm):
        return self._sign(data, signature_algorithm.algorithm)

    def _verify(self, signature, data, algorithm):
        self._public_key.verify(signature, data, ec.ECDSA(algorithm))

    @property
    def curve(self):
        return self._public_key.curve

    key_size = _RemoteKey.key_size
    public_key = _RemoteKey.public_key
    exchange = _RemoteKey._not_exportable
    private_numbers = _RemoteKey._not_exportable
    private_bytes = _RemoteKey._not_exportable
