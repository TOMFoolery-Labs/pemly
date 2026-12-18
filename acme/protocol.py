"""What every ACME request has in common: errors, nonces, and checking who signed it."""

import functools
import hashlib
import hmac
import json
import logging
import secrets
import struct
import time
import uuid
from dataclasses import dataclass

from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import HttpResponse, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from . import jose
from .models import NONCE_LIFETIME, Account, Issuer, UsedNonce

logger = logging.getLogger(__name__)

ERROR = 'urn:ietf:params:acme:error:'
# The largest legitimate request is a certificate request for a hundred names.
MAX_BODY = 64 * 1024


class AcmeError(Exception):
    def __init__(self, kind: str, detail: str, status: int = 400, **extra):
        self.kind, self.detail, self.status, self.extra = kind, detail, status, extra
        super().__init__(detail)

    def response(self) -> HttpResponse:
        body = {'type': ERROR + self.kind, 'detail': self.detail, 'status': self.status, **self.extra}
        return JsonResponse(body, status=self.status, content_type='application/problem+json')


# -----------------------------------------------------------------------------
# Nonces
# -----------------------------------------------------------------------------
def _nonce_mac(raw: bytes) -> bytes:
    key = hashlib.sha256(b'pemly-acme-nonce:' + settings.SECRET_KEY.encode()).digest()
    return hmac.new(key, raw, hashlib.sha256).digest()[:16]


def new_nonce() -> str:
    """A nonce that Pemly can recognise as its own without having stored it."""
    raw = struct.pack('>Q', int(time.time())) + secrets.token_bytes(12)
    return jose.b64encode(raw + _nonce_mac(raw))


def check_nonce(nonce) -> None:
    try:
        decoded = jose.b64decode(nonce)
    except jose.JoseError:
        decoded = b''
    raw, mac = decoded[:20], decoded[20:]
    if len(decoded) != 36 or not hmac.compare_digest(mac, _nonce_mac(raw)):
        raise AcmeError('badNonce', "The nonce is not one this server issued")
    if time.time() - struct.unpack('>Q', raw[:8])[0] > NONCE_LIFETIME.total_seconds():
        raise AcmeError('badNonce', "The nonce has expired")


def use_nonce(nonce: str) -> None:
    """Record a nonce as used, refusing it if it already was."""
    try:
        with transaction.atomic():
            UsedNonce.objects.create(value=nonce)
    except IntegrityError:
        raise AcmeError('badNonce', "The nonce has already been used")
    # Now and then, forget the ones too old to be accepted anyway.
    if secrets.randbelow(200) == 0:
        UsedNonce.objects.filter(used_at__lt=timezone.now() - 2 * NONCE_LIFETIME).delete()


# -----------------------------------------------------------------------------
# Requests
# -----------------------------------------------------------------------------
@dataclass
class AcmeRequest:
    """A request whose signature has been checked."""

    http: object
    issuer: Issuer
    payload: object  # None for a read ("POST-as-GET")
    account: Account | None = None
    jwk: dict | None = None  # set when the request carried its own key

    def url(self, name: str, *args) -> str:
        return self.http.build_absolute_uri(reverse(f'acme:{name}', args=[self.issuer.ca_id, *args]))

    def require(self, payload_type=dict):
        if not isinstance(self.payload, payload_type):
            raise AcmeError('malformed', "The request needs a JSON object as its payload")
        return self.payload


def get_issuer(ca_id) -> Issuer:
    issuer = Issuer.objects.select_related('ca').filter(ca_id=ca_id, enabled=True).first()
    if issuer is None:
        raise AcmeError('malformed', "ACME is not turned on for this certificate authority", status=404)
    return issuer


def _account_from_kid(request, issuer: Issuer, kid) -> Account:
    prefix = request.build_absolute_uri(reverse('acme:account', args=[issuer.ca_id, uuid.UUID(int=0)]))
    prefix = prefix[:-len(str(uuid.UUID(int=0)))]
    account = None
    if isinstance(kid, str) and kid.startswith(prefix):
        try:
            account = Account.objects.select_related('key').filter(pk=uuid.UUID(kid[len(prefix):]), issuer=issuer).first()
        except ValueError:
            pass
    if account is None:
        raise AcmeError('accountDoesNotExist', "There is no such account")
    return account


def _authenticate(request, issuer: Issuer, auth: str) -> AcmeRequest:
    if request.content_type != 'application/jose+json':
        raise AcmeError('malformed', "Requests must have the content type application/jose+json", status=415)
    if len(request.body) > MAX_BODY:
        raise AcmeError('malformed', "The request is too large", status=413)
    try:
        jws = jose.Jws(request.body)
        header = jws.header
        if header.get('alg') not in jose.SIGNATURE_ALGORITHMS:
            raise AcmeError(
                'badSignatureAlgorithm', "Unsupported signature algorithm",
                algorithms=list(jose.SIGNATURE_ALGORITHMS),
            )
        # The URL is signed so that a request for one resource cannot be replayed at another.
        # It can only fail to match when the reverse proxy changes the host or the scheme.
        expected = request.build_absolute_uri(request.path)
        if header.get('url') != expected:
            raise AcmeError('unauthorized', f"The request was signed for a different URL than {expected}", status=401)
        check_nonce(header.get('nonce'))

        has_jwk, has_kid = 'jwk' in header, 'kid' in header
        if has_jwk == has_kid:
            raise AcmeError('malformed', "Send exactly one of jwk and kid")
        if has_jwk and auth == 'account' or has_kid and auth == 'jwk':
            raise AcmeError('malformed', f"This request must be signed with {'kid' if auth == 'account' else 'jwk'}")

        account, jwk = None, None
        if has_kid:
            account = _account_from_kid(request, issuer, header['kid'])
            key = jose.load_jwk(account.jwk)
        else:
            jwk = header['jwk']
            key = jose.load_jwk(jwk)
        jws.verify(key)
        payload = jws.payload
    except jose.JoseError as exc:
        raise AcmeError('malformed', str(exc))

    use_nonce(header['nonce'])
    if account is not None:
        if not account.usable:
            raise AcmeError('unauthorized', "This account or its enrollment key is no longer active", status=403)
        Account.objects.filter(pk=account.pk).update(last_used_at=timezone.now())
    return AcmeRequest(request, issuer, payload, account, jwk)


def _finish(request, issuer_id, response: HttpResponse) -> HttpResponse:
    response['Replay-Nonce'] = new_nonce()
    response['Cache-Control'] = 'no-store'
    index = request.build_absolute_uri(reverse('acme:directory', args=[issuer_id]))
    response['Link'] = ', '.join(filter(None, [response.get('Link'), f'<{index}>;rel="index"']))
    return response


def endpoint(auth: str | None = 'account'):
    """
    Wrap a view as an ACME endpoint.

    auth is 'account' for requests signed by a registered account, 'jwk' for ones that
    carry their own key, 'either', or None for the two endpoints that are plain GETs.
    """
    def decorate(view):
        @csrf_exempt
        @functools.wraps(view)
        def wrapper(request, ca_id, *args, **kwargs):
            try:
                issuer = get_issuer(ca_id)
                if auth is None:
                    if request.method not in ('GET', 'HEAD'):
                        raise AcmeError('malformed', "Use GET", status=405)
                    response = view(request, issuer, *args, **kwargs)
                else:
                    if request.method != 'POST':
                        raise AcmeError('malformed', "Use POST, with an empty payload to read", status=405)
                    response = view(_authenticate(request, issuer, auth), *args, **kwargs)
            except AcmeError as exc:
                response = exc.response()
            except Exception:
                # Clients expect an ACME error, not Django's error page.
                logger.exception("ACME request failed: %s", request.path)
                response = AcmeError('serverInternal', "Something went wrong on the server", status=500).response()
            return _finish(request, ca_id, response)
        return wrapper
    return decorate


def json_response(body: dict, status: int = 200, **headers) -> HttpResponse:
    response = HttpResponse(json.dumps(body), status=status, content_type='application/json')
    for name, value in headers.items():
        response[name.replace('_', '-')] = value
    return response
