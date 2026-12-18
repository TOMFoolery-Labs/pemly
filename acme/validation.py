"""
Checking that a client controls a name.

This makes Pemly connect to machines that a client names, so it is written to be useless
for reaching anything else:

  - only ports 80 and 443, and only the path that the check needs
  - never an address on this machine or a link-local one, which is where cloud platforms
    serve credentials
  - the address is resolved once and connected to directly, so a name cannot resolve to an
    acceptable address for the check and a different one for the connection
  - a redirect is followed only to the same host name
  - nothing the other machine answers is ever passed back to the client
"""

import hashlib
import http.client
import ipaddress
import logging
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.resolver
from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from . import jose
from .models import VALIDATION_DEADLINE, Authorization, Challenge, Order

logger = logging.getLogger(__name__)

HTTP_PORT = 80
HTTPS_PORT = 443
CONNECT_TIMEOUT = 5
# For one whole request, however slowly the other side answers.
REQUEST_DEADLINE = 10
MAX_REDIRECTS = 3
# A correct answer is under 100 bytes.
MAX_BODY = 512
DNS_LIFETIME = 8
USER_AGENT = 'Pemly-ACME-validation'

ERROR = 'urn:ietf:params:acme:error:'


class CheckFailed(Exception):
    def __init__(self, kind: str, detail: str):
        self.problem = {'type': ERROR + kind, 'detail': detail}
        super().__init__(detail)


def key_authorization(challenge: Challenge) -> str:
    return f'{challenge.token}.{challenge.authorization.order.account.thumbprint}'


# -----------------------------------------------------------------------------
# Addresses
# -----------------------------------------------------------------------------
def forbidden(address: str) -> bool:
    """Whether Pemly must not connect to this address."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True
    return any(ip.version == network.version and ip in network for network in settings.ACME_BLOCKED_NETWORKS)


def resolve(host: str) -> list[str]:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise CheckFailed('dns', f"{host} does not resolve to an address")
    addresses = list(dict.fromkeys(info[4][0] for info in found))
    # Refused if any is, rather than skipping it: the name's owner should fix the record.
    if any(forbidden(address) for address in addresses):
        raise CheckFailed('connection', f"{host} resolves to an address that Pemly does not connect to")
    return addresses


# -----------------------------------------------------------------------------
# http-01
# -----------------------------------------------------------------------------
class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a chosen address, while asking for the host name."""

    def __init__(self, address, port, host, **kwargs):
        # Not verified: a server asking for its first certificate has none to show. The
        # check does not rely on it, only on the token that comes back.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(address, port, context=context, **kwargs)
        self._server_name = host

    def connect(self):
        plain = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(plain, server_hostname=self._server_name)


def _fetch(scheme: str, host: str, address: str, path: str) -> tuple[int, str, bytes]:
    """One request to one address. Returns status, Location header and the start of the body."""
    if scheme == 'https':
        conn = _PinnedHTTPS(address, HTTPS_PORT, host, timeout=CONNECT_TIMEOUT)
    else:
        conn = http.client.HTTPConnection(address, HTTP_PORT, timeout=CONNECT_TIMEOUT)

    def give_up():
        # Unblocks a read that the other side is dragging out byte by byte.
        try:
            conn.sock.shutdown(socket.SHUT_RDWR)
        except (OSError, AttributeError):
            pass

    watchdog = threading.Timer(REQUEST_DEADLINE, give_up)
    watchdog.daemon = True
    watchdog.start()
    try:
        conn.request('GET', path, headers={
            'Host': host, 'User-Agent': USER_AGENT, 'Accept': '*/*', 'Connection': 'close',
        })
        response = conn.getresponse()
        return response.status, response.getheader('Location') or '', response.read(MAX_BODY + 1)
    finally:
        watchdog.cancel()
        conn.close()


def _redirect_target(current: str, location: str, host: str) -> tuple[str, str]:
    target = urlsplit(urljoin(current, location))
    try:
        port = target.port
    except ValueError:
        port = -1
    default = {'http': HTTP_PORT, 'https': HTTPS_PORT}.get(target.scheme)
    if default is None or (target.hostname or '').lower() != host or port not in (None, default):
        raise CheckFailed('connection', f"{host} redirects somewhere other than itself, which is not followed")
    path = target.path or '/'
    return target.scheme, f'{path}?{target.query}' if target.query else path


def check_http(host: str, token: str, expected: str) -> None:
    scheme, path = 'http', f'/.well-known/acme-challenge/{token}'
    for _ in range(MAX_REDIRECTS + 1):
        failure = None
        for address in resolve(host)[:2]:
            try:
                status, location, body = _fetch(scheme, host, address, path)
                break
            except (OSError, http.client.HTTPException) as exc:
                failure = exc
        else:
            logger.info("ACME http-01 for %s could not connect: %s", host, failure)
            raise CheckFailed('connection', f"Could not connect to {host} on port {HTTP_PORT if scheme == 'http' else HTTPS_PORT}")

        if status in (301, 302, 303, 307, 308) and location:
            scheme, path = _redirect_target(f'{scheme}://{host}{path}', location, host)
            continue
        if status != 200:
            raise CheckFailed('unauthorized', f"{host} answered the check with HTTP {status}")
        if len(body) > MAX_BODY or body.decode('ascii', 'replace').strip() != expected:
            raise CheckFailed('unauthorized', f"{host} did not answer the check with the expected value")
        return
    raise CheckFailed('connection', f"{host} redirects too many times")


# -----------------------------------------------------------------------------
# dns-01
# -----------------------------------------------------------------------------
def check_dns(name: str, expected: str) -> None:
    record = f'_acme-challenge.{name}'
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_LIFETIME
    try:
        answer = resolver.resolve(record, 'TXT')
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        raise CheckFailed('dns', f"There is no TXT record at {record}")
    except dns.exception.DNSException as exc:
        logger.info("ACME dns-01 for %s failed: %s", name, exc)
        raise CheckFailed('dns', f"Could not look up the TXT record at {record}")
    values = {b''.join(rdata.strings).decode('ascii', 'replace') for rdata in answer}
    if expected not in values:
        raise CheckFailed('unauthorized', f"The TXT record at {record} does not have the expected value")


# -----------------------------------------------------------------------------
# Running a check and recording the result
# -----------------------------------------------------------------------------
def _check(challenge: Challenge) -> None:
    name = challenge.authorization.name
    expected = key_authorization(challenge)
    if challenge.type == Challenge.Type.HTTP:
        check_http(name, challenge.token, expected)
    else:
        check_dns(name, jose.b64encode(hashlib.sha256(expected.encode()).digest()))


@transaction.atomic
def _record(challenge_id, problem: dict | None) -> None:
    challenge = Challenge.objects.select_for_update().select_related('authorization__order').get(pk=challenge_id)
    if challenge.status != Challenge.Status.PROCESSING:
        return
    authorization, order = challenge.authorization, challenge.authorization.order
    if problem is None:
        challenge.status, challenge.validated_at = Challenge.Status.VALID, timezone.now()
        authorization.status = Authorization.Status.VALID
    else:
        challenge.status, challenge.error = Challenge.Status.INVALID, problem
        authorization.status = Authorization.Status.INVALID
    challenge.save(update_fields=['status', 'validated_at', 'error'])
    authorization.save(update_fields=['status'])

    if order.status != Order.Status.PENDING:
        return
    if problem is not None:
        order.status, order.error = Order.Status.INVALID, problem
    elif not order.authorizations.exclude(status=Authorization.Status.VALID).exists():
        order.status = Order.Status.READY
    order.save(update_fields=['status', 'error'])


def validate(challenge_id) -> None:
    """Run the check for a challenge that has been marked as processing."""
    challenge = Challenge.objects.select_related('authorization__order__account').get(pk=challenge_id)
    started = time.monotonic()
    try:
        _check(challenge)
        problem = None
    except CheckFailed as exc:
        problem = exc.problem
    except Exception:
        logger.exception("ACME validation of %s failed unexpectedly", challenge.authorization.name)
        problem = {'type': ERROR + 'serverInternal', 'detail': "The check could not be carried out"}
    logger.info(
        "ACME %s for %s: %s after %.1fs", challenge.type, challenge.authorization.name,
        problem['detail'] if problem else 'passed', time.monotonic() - started,
    )
    _record(challenge_id, problem)


# A slow machine being checked must not use up the workers that serve the web interface.
_slots = threading.BoundedSemaphore(4)


def _in_background(challenge_id) -> None:
    with _slots:
        try:
            validate(challenge_id)
        except Exception:
            logger.exception("ACME validation thread failed")
        finally:
            connection.close()


def start(challenge_id) -> None:
    if settings.ACME_VALIDATE_IN_BACKGROUND:
        threading.Thread(target=_in_background, args=(challenge_id,), daemon=True).start()
    else:
        validate(challenge_id)


def settle(order: Order) -> Order:
    """Bring an order up to date with the clock: expiry, and checks whose thread has died."""
    if order.status not in (Order.Status.PENDING, Order.Status.READY):
        return order
    now = timezone.now()
    stale = list(Challenge.objects.filter(
        authorization__order=order, status=Challenge.Status.PROCESSING, started_at__lt=now - VALIDATION_DEADLINE,
    ))
    for challenge in stale:
        _record(challenge.pk, {'type': ERROR + 'serverInternal', 'detail': "The check did not finish. Start a new order."})
    if stale:
        order.refresh_from_db()
    if order.status in (Order.Status.PENDING, Order.Status.READY) and order.expired:
        order.status = Order.Status.INVALID
        order.error = {'type': ERROR + 'malformed', 'detail': "The order expired before it was completed"}
        order.save(update_fields=['status', 'error'])
        order.authorizations.filter(status=Authorization.Status.PENDING).update(status=Authorization.Status.EXPIRED)
    return order
