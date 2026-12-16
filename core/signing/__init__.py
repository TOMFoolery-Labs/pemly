"""
Certificate signing.

`issuer` builds and signs certificates. `backends` decides where a CA's private key
lives - encrypted in the database, in an HSM, or in a cloud KMS - and hands back an
object that signs like any other `cryptography` private key. Nothing outside this
package needs to know which one it got.
"""

from .base import KeyBackend, SigningError
from .backends import (
    DATABASE,
    CAKey,
    available_backends,
    backend_choices,
    get_backend,
    provision_ca_key,
)

__all__ = [
    'DATABASE',
    'CAKey',
    'KeyBackend',
    'SigningError',
    'available_backends',
    'backend_choices',
    'get_backend',
    'provision_ca_key',
]
