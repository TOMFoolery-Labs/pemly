"""The ACME endpoints. See RFC 8555 for what each one is for."""

import json
import secrets
from datetime import timedelta, timezone as datetime_timezone

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import HttpResponse
from django.urls import reverse
from django.utils import timezone

from core.models import AuditLog, Certificate, CertificateStatus, RevocationReason
from core.signing import SigningError
from core.utils import get_client_ip

from . import issuance, jose, policy, validation
from .models import ORDER_LIFETIME, Account, Authorization, Challenge, EnrollmentKey, Order
from .protocol import AcmeError, AcmeRequest, endpoint, json_response

ABANDONED_AFTER = timedelta(days=7)

# RFC 5280 reason codes that a client may give. The others are for the CA to use.
REVOCATION_REASONS = {
    0: RevocationReason.UNSPECIFIED,
    1: RevocationReason.KEY_COMPROMISE,
    3: RevocationReason.AFFILIATION_CHANGED,
    4: RevocationReason.SUPERSEDED,
    5: RevocationReason.CESSATION_OF_OPERATION,
}


def _timestamp(moment) -> str:
    return moment.astimezone(datetime_timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _audit(request: AcmeRequest, action, account: Account, **details) -> None:
    AuditLog.log(
        action=action,
        resource_type='acme_account',
        resource_id=account.id,
        resource_name=account.key.name,
        details={'enrollment_key': account.key.name, 'certificate_authority': account.issuer.ca.name, **details},
        ip_address=get_client_ip(request.http),
        user_agent=request.http.META.get('HTTP_USER_AGENT', '')[:500],
    )


# -----------------------------------------------------------------------------
# Directory and nonces
# -----------------------------------------------------------------------------
@endpoint(auth=None)
def directory(request, issuer):
    def url(name):
        return request.build_absolute_uri(reverse(f'acme:{name}', args=[issuer.ca_id]))
    return json_response({
        'newNonce': url('new-nonce'),
        'newAccount': url('new-account'),
        'newOrder': url('new-order'),
        'revokeCert': url('revoke-cert'),
        'keyChange': url('key-change'),
        'meta': {'externalAccountRequired': True},
    })


@endpoint(auth=None)
def nonce(request, issuer):
    # The nonce itself is added to every response.
    return HttpResponse(status=200 if request.method == 'HEAD' else 204)


# -----------------------------------------------------------------------------
# Accounts
# -----------------------------------------------------------------------------
def _account_body(request: AcmeRequest, account: Account) -> dict:
    return {
        'status': account.status,
        'contact': account.contact,
        'orders': request.url('orders', account.id),
    }


def _contacts(value) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 10:
        raise AcmeError('invalidContact', "contact must be a short list of addresses")
    for contact in value:
        if not isinstance(contact, str) or not contact.startswith('mailto:') or not 8 < len(contact) <= 255:
            raise AcmeError('unsupportedContact', "Only mailto: contacts are supported")
    return value


def _enrollment_key(request: AcmeRequest, binding) -> EnrollmentKey:
    """Check the proof that the client was given an enrollment key (RFC 8555 section 7.3.4)."""
    invalid = AcmeError('unauthorized', "The external account binding is not valid", status=403)
    if binding is None:
        raise AcmeError(
            'externalAccountRequired',
            "Registering needs an enrollment key from Pemly, passed as the external account binding",
            status=403,
        )
    try:
        inner = jose.Jws(json.dumps(binding).encode())
        key = EnrollmentKey.objects.filter(key_id=inner.header.get('kid'), issuer=request.issuer).first()
        if key is None or not key.usable:
            raise invalid
        inner.verify_hmac(jose.b64decode(key.get_secret()))
        if inner.header.get('url') != request.url('new-account'):
            raise invalid
        # It must be this account key that the enrollment key was used to vouch for.
        if not isinstance(inner.payload, dict) or jose.canonical_jwk(inner.payload) != jose.canonical_jwk(request.jwk):
            raise invalid
    except (jose.JoseError, KeyError, TypeError):
        raise invalid
    return key


@endpoint(auth='jwk')
def new_account(request: AcmeRequest):
    payload = request.require()
    thumbprint = jose.thumbprint(request.jwk)
    account = Account.objects.select_related('key').filter(issuer=request.issuer, thumbprint=thumbprint).first()
    if account is not None:
        if not account.usable:
            raise AcmeError('unauthorized', "This account or its enrollment key is no longer active", status=403)
        return json_response(_account_body(request, account), Location=request.url('account', account.id))
    if payload.get('onlyReturnExisting'):
        raise AcmeError('accountDoesNotExist', "There is no account for this key")

    key = _enrollment_key(request, payload.get('externalAccountBinding'))
    contact = _contacts(payload.get('contact'))
    recent = key.accounts.filter(created_at__gte=timezone.now() - timedelta(hours=1)).count()
    if recent >= settings.ACME_ACCOUNTS_PER_KEY_PER_HOUR:
        raise AcmeError('rateLimited', "Too many clients registered with this enrollment key in the last hour", status=429)

    try:
        with transaction.atomic():
            account = Account.objects.create(
                key=key, issuer=request.issuer, jwk=jose.canonical_jwk(request.jwk), thumbprint=thumbprint,
                contact=contact, created_ip=get_client_ip(request.http),
                user_agent=request.http.META.get('HTTP_USER_AGENT', '')[:255],
            )
    except IntegrityError:
        # The same client registering twice at once: the other request made the account.
        account = Account.objects.get(issuer=request.issuer, thumbprint=thumbprint)
        return json_response(_account_body(request, account), Location=request.url('account', account.id))
    _audit(request, AuditLog.Action.ACME_ACCOUNT_CREATED, account)
    return json_response(_account_body(request, account), status=201, Location=request.url('account', account.id))


def _own(request: AcmeRequest, account_id) -> Account:
    if request.account.id != account_id:
        raise AcmeError('unauthorized', "That is another account", status=403)
    return request.account


@endpoint()
def account(request: AcmeRequest, account_id):
    account = _own(request, account_id)
    if request.payload is not None:
        payload = request.require()
        if 'contact' in payload:
            account.contact = _contacts(payload['contact'])
            account.save(update_fields=['contact'])
        if payload.get('status') == 'deactivated':
            account.status = Account.Status.DEACTIVATED
            account.save(update_fields=['status'])
            _audit(request, AuditLog.Action.ACME_ACCOUNT_DEACTIVATED, account, by='the client')
    return json_response(_account_body(request, account))


@endpoint()
def orders(request: AcmeRequest, account_id):
    account = _own(request, account_id)
    recent = account.orders.values_list('id', flat=True)[:50]
    return json_response({'orders': [request.url('order', order_id) for order_id in recent]})


@endpoint()
def key_change(request: AcmeRequest):
    """Replace an account's key, proving possession of the new one (RFC 8555 section 7.3.5)."""
    try:
        inner = jose.Jws(json.dumps(request.require()).encode())
        new_jwk = inner.header.get('jwk')
        inner.verify(jose.load_jwk(new_jwk))
        claims = inner.payload
    except jose.JoseError as exc:
        raise AcmeError('malformed', f"The inner request is not valid: {exc}")
    if inner.header.get('url') != request.url('key-change') or not isinstance(claims, dict):
        raise AcmeError('malformed', "The inner request was signed for a different URL")
    old = claims.get('oldKey')
    if claims.get('account') != request.url('account', request.account.id) \
            or not isinstance(old, dict) or jose.thumbprint(old) != request.account.thumbprint:
        raise AcmeError('malformed', "The inner request does not name this account and its current key")

    thumbprint = jose.thumbprint(new_jwk)
    taken = Account.objects.filter(issuer=request.issuer, thumbprint=thumbprint).first()
    if taken is not None:
        raise AcmeError('malformed', "Another account already uses that key", status=409)
    request.account.jwk, request.account.thumbprint = jose.canonical_jwk(new_jwk), thumbprint
    request.account.save(update_fields=['jwk', 'thumbprint'])
    return json_response(_account_body(request, request.account))


# -----------------------------------------------------------------------------
# Orders
# -----------------------------------------------------------------------------
def _order_body(request: AcmeRequest, order: Order) -> dict:
    body = {
        'status': order.status,
        'expires': _timestamp(order.expires_at),
        'identifiers': [{'type': 'dns', 'value': name} for name in order.identifiers],
        'authorizations': [request.url('authorization', pk) for pk in order.authorizations.values_list('id', flat=True)],
        'finalize': request.url('finalize', order.id),
    }
    if order.error:
        body['error'] = order.error
    if order.status == Order.Status.VALID and order.certificate_id:
        body['certificate'] = request.url('certificate', order.id)
    return body


def _get_order(request: AcmeRequest, order_id) -> Order:
    order = Order.objects.filter(pk=order_id, account=request.account).first()
    if order is None:
        raise AcmeError('malformed', "There is no such order", status=404)
    return validation.settle(order)


def _names(request: AcmeRequest, identifiers) -> list[str]:
    if not isinstance(identifiers, list) or not 0 < len(identifiers) <= policy.MAX_NAMES_PER_ORDER:
        raise AcmeError('malformed', f"An order needs between 1 and {policy.MAX_NAMES_PER_ORDER} identifiers")
    names, refused = [], []
    for identifier in identifiers:
        if not isinstance(identifier, dict) or identifier.get('type') != 'dns':
            raise AcmeError('unsupportedIdentifier', "Only DNS names are supported")
        try:
            name = policy.normalise(identifier.get('value'))
        except policy.InvalidName as exc:
            raise AcmeError('rejectedIdentifier', str(exc))
        if not policy.allowed(name, request.account.key.allowed_names):
            refused.append(name)
        elif name not in names:
            names.append(name)
    if refused:
        raise AcmeError(
            'rejectedIdentifier',
            "This enrollment key may not get certificates for: " + ', '.join(refused),
            status=403,
            subproblems=[{
                'type': 'urn:ietf:params:acme:error:rejectedIdentifier',
                'detail': "Not among the names this enrollment key allows",
                'identifier': {'type': 'dns', 'value': name},
            } for name in refused],
        )
    if not any(len(name) <= policy.MAX_COMMON_NAME for name in names):
        raise AcmeError('rejectedIdentifier', f"At least one name must be {policy.MAX_COMMON_NAME} characters or shorter")
    return names


@endpoint()
def new_order(request: AcmeRequest):
    names = _names(request, request.require().get('identifiers'))
    if not request.issuer.available:
        raise AcmeError('serverInternal', "This certificate authority cannot sign at the moment", status=503)
    recent = request.account.orders.filter(created_at__gte=timezone.now() - timedelta(hours=1)).count()
    if recent >= settings.ACME_ORDERS_PER_ACCOUNT_PER_HOUR:
        response = AcmeError('rateLimited', "Too many orders from this account in the last hour", status=429).response()
        response['Retry-After'] = '600'
        return response

    # Now and then, clear out orders that were abandoned or failed. Ones that produced a
    # certificate are kept: they record which client it belongs to.
    if secrets.randbelow(50) == 0:
        Order.objects.filter(certificate__isnull=True, created_at__lt=timezone.now() - ABANDONED_AFTER).delete()

    with transaction.atomic():
        order = Order.objects.create(
            account=request.account, identifiers=names, expires_at=timezone.now() + ORDER_LIFETIME,
        )
        for name in names:
            wildcard = name.startswith('*.')
            authorization = Authorization.objects.create(order=order, name=name[2:] if wildcard else name, wildcard=wildcard)
            # A wildcard covers names with no machine to ask, so only DNS can vouch for it.
            types = [Challenge.Type.DNS] if wildcard else [Challenge.Type.HTTP, Challenge.Type.DNS]
            Challenge.objects.bulk_create(Challenge(authorization=authorization, type=kind) for kind in types)
    return json_response(_order_body(request, order), status=201, Location=request.url('order', order.id))


@endpoint()
def order(request: AcmeRequest, order_id):
    order = _get_order(request, order_id)
    return json_response(_order_body(request, order), Location=request.url('order', order.id))


@endpoint()
def finalize(request: AcmeRequest, order_id):
    order = _get_order(request, order_id)
    if order.status != Order.Status.READY:
        raise AcmeError('orderNotReady', f"The order is {order.status}, not ready", status=403)
    csr = issuance.load_csr(order, request.require().get('csr'))
    if not request.issuer.available:
        raise AcmeError('serverInternal', "This certificate authority cannot sign at the moment", status=503)

    with transaction.atomic():
        # Two finalize requests at once must not produce two certificates.
        order = Order.objects.select_for_update().get(pk=order.pk)
        if order.status != Order.Status.READY:
            raise AcmeError('orderNotReady', f"The order is {order.status}, not ready", status=403)
        try:
            order.certificate = issuance.issue(request.http, order, csr)
        except SigningError:
            # Left ready, so that the client can try again once the key store answers.
            raise AcmeError('serverInternal', "The certificate could not be signed. Try again later.", status=500)
        order.status = Order.Status.VALID
        order.save(update_fields=['status', 'certificate'])
    return json_response(_order_body(request, order), Location=request.url('order', order.id))


@endpoint()
def certificate(request: AcmeRequest, order_id):
    order = _get_order(request, order_id)
    if order.status != Order.Status.VALID or order.certificate is None:
        raise AcmeError('malformed', "This order has no certificate", status=404)
    # The certificate, then any intermediates. Clients are expected to have the root already.
    chain = order.certificate.get_server_chain_pem().strip() + '\n'
    return HttpResponse(chain, content_type='application/pem-certificate-chain')


# -----------------------------------------------------------------------------
# Authorizations and challenges
# -----------------------------------------------------------------------------
def _challenge_body(request: AcmeRequest, challenge: Challenge) -> dict:
    body = {
        'type': challenge.type,
        'url': request.url('challenge', challenge.id),
        'status': challenge.status,
        'token': challenge.token,
    }
    if challenge.validated_at:
        body['validated'] = _timestamp(challenge.validated_at)
    if challenge.error:
        body['error'] = challenge.error
    return body


def _authorization_body(request: AcmeRequest, authorization: Authorization) -> dict:
    body = {
        'identifier': {'type': 'dns', 'value': authorization.name},
        'status': authorization.status,
        'expires': _timestamp(authorization.order.expires_at),
        'challenges': [_challenge_body(request, challenge) for challenge in authorization.challenges.all()],
    }
    if authorization.wildcard:
        body['wildcard'] = True
    return body


@endpoint()
def authorization(request: AcmeRequest, authorization_id):
    found = Authorization.objects.select_related('order').filter(
        pk=authorization_id, order__account=request.account,
    ).first()
    if found is None:
        raise AcmeError('malformed', "There is no such authorization", status=404)
    validation.settle(found.order)
    found.refresh_from_db()
    if request.payload is not None and request.require().get('status') == 'deactivated' \
            and found.status in (Authorization.Status.PENDING, Authorization.Status.VALID):
        found.status = Authorization.Status.DEACTIVATED
        found.save(update_fields=['status'])
        Order.objects.filter(pk=found.order_id, status__in=[Order.Status.PENDING, Order.Status.READY]).update(
            status=Order.Status.INVALID,
            error={'type': 'urn:ietf:params:acme:error:unauthorized', 'detail': "An authorization was deactivated"},
        )
    return json_response(_authorization_body(request, found))


@endpoint()
def challenge(request: AcmeRequest, challenge_id):
    found = Challenge.objects.select_related('authorization__order').filter(
        pk=challenge_id, authorization__order__account=request.account,
    ).first()
    if found is None:
        raise AcmeError('malformed', "There is no such challenge", status=404)
    order = validation.settle(found.authorization.order)
    found.refresh_from_db()

    # An empty object asks for the check to be run. An empty payload only reads.
    if request.payload is not None and found.status == Challenge.Status.PENDING \
            and found.authorization.status == Authorization.Status.PENDING and order.status == Order.Status.PENDING:
        started = Challenge.objects.filter(pk=found.pk, status=Challenge.Status.PENDING).update(
            status=Challenge.Status.PROCESSING, started_at=timezone.now(),
        )
        if started:
            validation.start(found.pk)
            found.refresh_from_db()
    up = request.url('authorization', found.authorization_id)
    return json_response(_challenge_body(request, found), Link=f'<{up}>;rel="up"')


# -----------------------------------------------------------------------------
# Revocation
# -----------------------------------------------------------------------------
@endpoint(auth='either')
def revoke(request: AcmeRequest):
    payload = request.require()
    try:
        presented = x509.load_der_x509_certificate(jose.b64decode(payload.get('certificate')))
    except (ValueError, TypeError):
        raise AcmeError('malformed', "The certificate could not be read")
    reason = payload.get('reason', 0)
    if isinstance(reason, bool) or reason not in REVOCATION_REASONS:
        raise AcmeError('badRevocationReason', "Use reason 0, 1, 3, 4 or 5")

    # Only certificates that were issued here, so that others stay in people's hands.
    known = Certificate.objects.filter(
        ca=request.issuer.ca, serial_number__iexact=format(presented.serial_number, 'x'), acme_orders__isnull=False,
    ).distinct().first()
    if known is None or x509.load_pem_x509_certificate(known.certificate_pem.encode()) != presented:
        raise AcmeError('unauthorized', "This certificate was not issued by this ACME server", status=403)

    if request.account is not None:
        permitted = known.acme_orders.filter(account=request.account).exists()
        revoker = request.account
    else:
        # Signed with the certificate's own key, which is as good a claim to it as any.
        def spki(key):
            return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        permitted = spki(jose.load_jwk(request.jwk)) == spki(presented.public_key())
        revoker = None
    if not permitted:
        raise AcmeError('unauthorized', "Only the account that got this certificate, or its key, can revoke it", status=403)
    if known.status == CertificateStatus.REVOKED:
        raise AcmeError('alreadyRevoked', "The certificate is already revoked")

    known.revoke(reason=REVOCATION_REASONS[reason])
    try:
        known.ca.refresh_crl(force=True)
    except Exception:
        # The certificate is revoked either way; the list catches up at its next refresh.
        pass
    AuditLog.log(
        action=AuditLog.Action.CERT_REVOKED,
        resource_type='certificate',
        resource_id=known.id,
        resource_name=known.common_name,
        details={
            'reason': REVOCATION_REASONS[reason], 'serial_number': known.serial_number, 'method': 'acme',
            'acme_account': str(revoker.id) if revoker else None,
            'signed_with': 'the account key' if revoker else "the certificate's key",
        },
        ip_address=get_client_ip(request.http),
        user_agent=request.http.META.get('HTTP_USER_AGENT', '')[:500],
    )
    return HttpResponse(status=200)
