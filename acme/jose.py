"""
The signed-JSON format (JWS, RFC 7515) that ACME requests arrive in.

Only what ACME uses: the flattened JSON serialization, signed with an RSA or NIST
elliptic-curve key, or with a shared secret for an enrollment key.
"""

import base64
import binascii
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# Algorithm name -> (curve, hash). The algorithm is tied to the curve: ES256 means P-256.
_EC = {
    'ES256': (ec.SECP256R1, hashes.SHA256),
    'ES384': (ec.SECP384R1, hashes.SHA384),
    'ES512': (ec.SECP521R1, hashes.SHA512),
}
_CURVES = {'P-256': ec.SECP256R1, 'P-384': ec.SECP384R1, 'P-521': ec.SECP521R1}
SIGNATURE_ALGORITHMS = ('RS256', *_EC)

MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192


class JoseError(ValueError):
    pass


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def b64decode(text) -> bytes:
    if not isinstance(text, str):
        raise JoseError("Expected a base64url string")
    # The RFC forbids padding, and accepting it would let one request take several forms.
    if '=' in text or not text.isascii():
        raise JoseError("Invalid base64url")
    try:
        return base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_', validate=True)
    except (binascii.Error, ValueError):
        raise JoseError("Invalid base64url")


def _integer(jwk: dict, member: str) -> int:
    return int.from_bytes(b64decode(jwk.get(member)), 'big')


def load_jwk(jwk):
    """Return the public key that a JWK describes."""
    if not isinstance(jwk, dict):
        raise JoseError("The key must be a JSON object")
    # Private members have no place in a request, and a client that sends them has a bug
    # worth stopping at.
    if any(member in jwk for member in ('d', 'p', 'q', 'dp', 'dq', 'qi', 'k')):
        raise JoseError("The key includes private parts")
    try:
        if jwk.get('kty') == 'RSA':
            key = rsa.RSAPublicNumbers(_integer(jwk, 'e'), _integer(jwk, 'n')).public_key()
            if not MIN_RSA_BITS <= key.key_size <= MAX_RSA_BITS:
                raise JoseError(f"RSA keys must be {MIN_RSA_BITS} to {MAX_RSA_BITS} bits")
            return key
        if jwk.get('kty') == 'EC':
            curve = _CURVES.get(jwk.get('crv'))
            if curve is None:
                raise JoseError("Unsupported curve")
            return ec.EllipticCurvePublicNumbers(_integer(jwk, 'x'), _integer(jwk, 'y'), curve()).public_key()
    except JoseError:
        raise
    except (ValueError, TypeError) as exc:
        raise JoseError(f"Invalid key: {exc}")
    raise JoseError("Unsupported key type; use RSA or EC")


def canonical_jwk(jwk: dict) -> dict:
    """The members that define the key, which is what two keys are compared by."""
    members = ('e', 'kty', 'n') if jwk.get('kty') == 'RSA' else ('crv', 'kty', 'x', 'y')
    return {member: jwk[member] for member in members}


def thumbprint(jwk: dict) -> str:
    """RFC 7638."""
    load_jwk(jwk)
    encoded = json.dumps(canonical_jwk(jwk), sort_keys=True, separators=(',', ':')).encode()
    return b64encode(hashlib.sha256(encoded).digest())


class Jws:
    """A parsed, not yet verified, signed request."""

    def __init__(self, body: bytes):
        try:
            outer = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise JoseError("The request is not JSON")
        if not isinstance(outer, dict):
            raise JoseError("The request must be a JSON object")
        # RFC 8555 section 6.2: none of the things that would make it ambiguous.
        if 'header' in outer or 'signatures' in outer:
            raise JoseError("Use the flattened JWS form without an unprotected header")
        self._protected = outer.get('protected')
        self._payload = outer.get('payload')
        self.signature = b64decode(outer.get('signature'))
        try:
            self.header = json.loads(b64decode(self._protected))
        except ValueError:
            raise JoseError("The protected header is not JSON")
        if not isinstance(self.header, dict) or not isinstance(self._payload, str):
            raise JoseError("Malformed JWS")
        self.payload_bytes = b64decode(self._payload)

    @property
    def signed(self) -> bytes:
        return f'{self._protected}.{self._payload}'.encode()

    @property
    def payload(self):
        """The payload as JSON. An empty payload, which marks a read, is None."""
        if not self.payload_bytes:
            return None
        try:
            return json.loads(self.payload_bytes)
        except (ValueError, UnicodeDecodeError):
            raise JoseError("The payload is not JSON")

    def verify(self, public_key) -> None:
        algorithm = self.header.get('alg')
        try:
            if algorithm == 'RS256' and isinstance(public_key, rsa.RSAPublicKey):
                public_key.verify(self.signature, self.signed, padding.PKCS1v15(), hashes.SHA256())
                return
            if algorithm in _EC and isinstance(public_key, ec.EllipticCurvePublicKey):
                curve, digest = _EC[algorithm]
                size = (public_key.curve.key_size + 7) // 8
                if not isinstance(public_key.curve, curve) or len(self.signature) != 2 * size:
                    raise JoseError("The signature does not fit the key")
                r = int.from_bytes(self.signature[:size], 'big')
                s = int.from_bytes(self.signature[size:], 'big')
                public_key.verify(encode_dss_signature(r, s), self.signed, ec.ECDSA(digest()))
                return
        except InvalidSignature:
            raise JoseError("The signature is not valid")
        raise JoseError(f"Unsupported signature algorithm for this key; use one of {', '.join(SIGNATURE_ALGORITHMS)}")

    def verify_hmac(self, secret: bytes) -> None:
        if self.header.get('alg') != 'HS256':
            raise JoseError("Sign the external account binding with HS256")
        expected = hmac.new(secret, self.signed, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, self.signature):
            raise JoseError("The signature is not valid")
