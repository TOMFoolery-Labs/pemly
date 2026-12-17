"""Registry of the places a CA private key can live."""

from dataclasses import dataclass

from .aws_kms import AwsKmsBackend
from .base import KeyBackend, SigningError, describe_public_key, validate_key_spec
from .pkcs11 import Pkcs11Backend

# Not a KeyBackend: the key is stored, encrypted, on the CA row itself, and is the
# only kind that can be exported, air-gapped or restored.
DATABASE = 'database'
DATABASE_LABEL = 'Pemly database (encrypted)'

_BACKENDS: dict[str, KeyBackend] = {
    backend.name: backend for backend in (Pkcs11Backend(), AwsKmsBackend())
}


@dataclass
class CAKey:
    """A key for a new CA, and what the CA needs to store to find it again."""

    private_key: object
    backend: str = DATABASE
    reference: str = ''
    pem: str = ''  # Database keys only
    created: bool = True  # False for a key that already existed

    @property
    def spec(self) -> tuple[str, int]:
        return describe_public_key(self.private_key.public_key())


def get_backend(name: str) -> KeyBackend:
    """Return a configured external key store."""
    backend = _BACKENDS.get(name)
    if backend is None:
        raise SigningError(f"Unknown key storage '{name}'")
    if not backend.is_configured():
        raise SigningError(f"{backend.label} is not configured on this server")
    return backend


def available_backends() -> list[KeyBackend]:
    """The external key stores this deployment has configured."""
    return [backend for backend in _BACKENDS.values() if backend.is_configured()]


def backend_choices() -> list[tuple[str, str]]:
    """Form choices: the database, plus whatever else is configured."""
    return [(DATABASE, DATABASE_LABEL)] + [(b.name, b.label) for b in available_backends()]


def provision_ca_key(
    algorithm: str,
    size: int,
    label: str,
    backend: str = DATABASE,
    reference: str = '',
) -> CAKey:
    """
    Create the key for a new CA, or adopt an existing one from an external store.

    When `reference` is given the key's real algorithm and size win over the
    requested ones; read them back from CAKey.spec.
    """
    if backend == DATABASE:
        from .issuer import generate_private_key, private_key_to_pem
        key = generate_private_key(algorithm, size)
        return CAKey(private_key=key, pem=private_key_to_pem(key))

    store = get_backend(backend)
    created = not reference
    if created:
        validate_key_spec(algorithm, size)
        reference = store.create_key(label, algorithm, size)
    reference, public_key = store.resolve(reference)
    describe_public_key(public_key)
    return CAKey(
        private_key=store.private_key(reference, public_key),
        backend=backend,
        reference=reference,
        created=created,
    )
