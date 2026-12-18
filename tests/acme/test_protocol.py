"""The ACME server, driven the way a client drives it."""

import ipaddress
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.utils import timezone
from freezegun import freeze_time

from acme import jose, validation
from acme.models import Account, Challenge, EnrollmentKey, Issuer, Order
from core.models import AuditLog, Certificate, CertificateStatus
from tests.acme.conftest import AcmeClient, make_ca, make_csr, sign
from tests.factories import CertificateFactory

pytestmark = pytest.mark.django_db
ERROR = 'urn:ietf:params:acme:error:'


def error(response):
    assert response['Content-Type'] == 'application/problem+json', response.content
    return response.json()['type'].removeprefix(ERROR)


# -----------------------------------------------------------------------------
# Getting a certificate
# -----------------------------------------------------------------------------
def test_directory(client, issuer):
    response = client.http.get(client.url('directory'))

    body = response.json()
    assert body['meta'] == {'externalAccountRequired': True}
    assert body['newOrder'] == client.url('new-order')
    assert response['Replay-Nonce'] and 'rel="index"' in response['Link']


def test_a_client_gets_a_certificate(client, enrollment, checks, ca, root, owner):
    assert client.register(enrollment, contact=['mailto:ops@example.com']).status_code == 201
    order = client.order('web1.corp.example.com', 'WEB2.corp.example.com.')
    assert order.status_code == 201
    assert order.json()['status'] == 'pending'
    assert [i['value'] for i in order.json()['identifiers']] == ['web1.corp.example.com', 'web2.corp.example.com']

    for response in client.prove(order):
        assert response.json()['status'] == 'valid'
    # Each name was checked with the value only this account can have produced
    thumbprint = jose.thumbprint(client.jwk)
    assert sorted(host for host, _, _ in checks.http) == ['web1.corp.example.com', 'web2.corp.example.com']
    assert all(expected == f'{token}.{thumbprint}' for _, token, expected in checks.http)
    assert client.post(order['Location']).json()['status'] == 'ready'

    # The request asks for more than it should get
    key, csr = make_csr(
        ['web1.corp.example.com', 'web2.corp.example.com'],
        subject=x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Somebody Else Inc'),
            x509.NameAttribute(NameOID.COMMON_NAME, 'web1.corp.example.com'),
        ]),
        extensions=[(x509.BasicConstraints(ca=True, path_length=None), True)],
    )
    done = client.finalize(order, csr)
    assert done.json()['status'] == 'valid'
    chain = client.post(done.json()['certificate'])
    assert chain['Content-Type'] == 'application/pem-certificate-chain'
    leaf, intermediate = x509.load_pem_x509_certificates(chain.content)

    leaf.verify_directly_issued_by(intermediate)
    intermediate.verify_directly_issued_by(x509.load_pem_x509_certificate(root.certificate_pem.encode()))
    assert leaf.public_key() == key.public_key()
    assert leaf.subject.rfc4514_string() == 'CN=web1.corp.example.com'
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ['web1.corp.example.com', 'web2.corp.example.com']
    assert leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert timedelta(days=89) < leaf.not_valid_after_utc - timezone.now() < timedelta(days=91)

    # It is an ordinary certificate everywhere else in Pemly
    stored = Certificate.objects.get()
    assert (stored.ca, stored.created_by, stored.status) == (ca, owner, CertificateStatus.ACTIVE)
    assert stored.san_dns_names == ['web1.corp.example.com', 'web2.corp.example.com']
    assert stored.private_key_pem_encrypted == ''
    assert int(stored.serial_number, 16) == leaf.serial_number
    entry = AuditLog.objects.get(action=AuditLog.Action.CERT_ISSUED)
    assert entry.details['generation_method'] == 'acme'
    assert entry.details['enrollment_key'] == 'Web servers'
    assert AuditLog.objects.filter(action=AuditLog.Action.ACME_ACCOUNT_CREATED).count() == 1


@pytest.mark.parametrize('key', [
    rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP521R1()),
], ids=['RS256', 'ES384', 'ES512'])
def test_every_supported_account_key_works(issuer, enrollment, checks, key):
    client = AcmeClient(issuer, key)
    assert client.register(enrollment).status_code == 201

    assert len(client.issue('web1.corp.example.com')) == 2


def test_a_root_sends_only_the_certificate(root, owner, checks):
    issuer = Issuer.objects.create(ca=root, enabled=True)
    client = AcmeClient(issuer)
    client.register(EnrollmentKey.generate(issuer=issuer, name='k', allowed_names=['a.example.com'], created_by=owner))

    assert len(client.issue('a.example.com')) == 1


def test_wildcards_are_proven_through_dns_only(registered, checks):
    order = registered.order('*.corp.example.com')
    authorization = registered.post(order.json()['authorizations'][0]).json()

    assert authorization['wildcard'] is True
    assert authorization['identifier'] == {'type': 'dns', 'value': 'corp.example.com'}
    assert [c['type'] for c in authorization['challenges']] == ['dns-01']

    leaf = registered.issue('*.corp.example.com')[0]
    assert leaf.subject.rfc4514_string() == 'CN=*.corp.example.com'
    name, expected = checks.dns[-1]
    assert name == 'corp.example.com' and len(jose.b64decode(expected)) == 32


def test_renewing_links_the_certificates(registered):
    registered.issue('web1.corp.example.com')
    registered.issue('web2.corp.example.com')
    registered.issue('web1.corp.example.com')

    first, other, second = Certificate.objects.order_by('created_at')
    assert (first.renewed_from, other.renewed_from, second.renewed_from) == (None, None, first)
    assert AuditLog.objects.filter(action=AuditLog.Action.CERT_RENEWED).count() == 1


# -----------------------------------------------------------------------------
# Who may register
# -----------------------------------------------------------------------------
def test_registering_needs_an_enrollment_key(client):
    response = client.post(client.url('new-account'), {'termsOfServiceAgreed': True})

    assert (response.status_code, error(response)) == (403, 'externalAccountRequired')
    assert not Account.objects.exists()


def test_bad_enrollment_proofs_are_refused(client, enrollment, issuer, root, owner):
    key, secret = enrollment
    other_issuer = Issuer.objects.create(ca=root, enabled=True)
    elsewhere, _ = EnrollmentKey.generate(issuer=other_issuer, name='other CA', allowed_names=[], created_by=owner)
    stranger = AcmeClient(issuer)
    bindings = {
        'wrong secret': client.binding(enrollment, secret=jose.b64encode(b'x' * 32)),
        'another CA': client.binding((elsewhere, elsewhere.get_secret())),
        'another URL': client.binding(enrollment, url=client.url('new-order')),
        "somebody else's key": client.binding(enrollment, jwk=stranger.jwk),
        'not HMAC': sign(client.key, {'alg': 'ES256', 'kid': key.key_id, 'url': client.url('new-account')}, client.jwk),
        'nonsense': {'protected': 'e30', 'payload': 'e30', 'signature': 'AA'},
        'not an object': 'yes',
    }

    for case, binding in bindings.items():
        response = client.post(client.url('new-account'), {'externalAccountBinding': binding})
        assert (response.status_code, error(response)) == (403, 'unauthorized'), case
    assert not Account.objects.exists()


@pytest.mark.parametrize('change', [{'is_active': False}, {'expires_at': timezone.now() - timedelta(minutes=1)}])
def test_a_revoked_or_expired_key_stops_everything(client, enrollment, checks, change):
    client.register(enrollment)
    client.issue('web1.corp.example.com')
    EnrollmentKey.objects.update(**change)

    assert client.order('web1.corp.example.com').status_code == 403
    newcomer = AcmeClient(enrollment[0].issuer)
    assert newcomer.register(enrollment).status_code == 403


def test_registering_twice_returns_the_same_account(client, enrollment):
    first = client.register(enrollment)
    client.kid = None
    again = client.post(client.url('new-account'), {'onlyReturnExisting': True})

    assert (first.status_code, again.status_code) == (201, 200)
    assert again['Location'] == first['Location']
    assert Account.objects.count() == 1


def test_an_unknown_key_has_no_account(client):
    response = client.post(client.url('new-account'), {'onlyReturnExisting': True})

    assert error(response) == 'accountDoesNotExist'


def test_a_client_can_deactivate_itself(registered):
    assert registered.post(registered.kid, {'status': 'deactivated'}).json()['status'] == 'deactivated'

    assert registered.order('web1.corp.example.com').status_code == 403


def test_registrations_are_limited(issuer, enrollment, settings):
    settings.ACME_ACCOUNTS_PER_KEY_PER_HOUR = 2
    codes = [AcmeClient(issuer).register(enrollment).status_code for _ in range(3)]

    assert codes == [201, 201, 429]


def test_changing_the_account_key(registered, issuer):
    old_kid, new_key = registered.kid, ec.generate_private_key(ec.SECP256R1())
    replacement = AcmeClient(issuer, new_key)
    url = registered.url('key-change')
    inner = sign(new_key, {'alg': 'ES256', 'jwk': replacement.jwk, 'url': url}, {'account': old_kid, 'oldKey': registered.jwk})

    assert registered.post(url, inner).status_code == 200

    replacement.kid = old_kid
    assert replacement.order('web1.corp.example.com').status_code == 201


def test_the_old_key_stops_working_after_a_change(registered, issuer):
    new_key = ec.generate_private_key(ec.SECP256R1())
    url = registered.url('key-change')
    inner = sign(
        new_key, {'alg': 'ES256', 'jwk': AcmeClient(issuer, new_key).jwk, 'url': url},
        {'account': registered.kid, 'oldKey': registered.jwk},
    )
    registered.post(url, inner)

    assert error(registered.order('web1.corp.example.com')) == 'malformed'


# -----------------------------------------------------------------------------
# Which names
# -----------------------------------------------------------------------------
def test_names_outside_the_key_are_refused(registered):
    response = registered.order('web1.corp.example.com', 'payroll.example.com', 'corp.example.com')

    assert (response.status_code, error(response)) == (403, 'rejectedIdentifier')
    refused = [problem['identifier']['value'] for problem in response.json()['subproblems']]
    assert refused == ['payroll.example.com', 'corp.example.com']
    assert not Order.objects.exists()


@pytest.mark.parametrize('identifiers,kind', [
    ([{'type': 'ip', 'value': '10.0.0.5'}], 'unsupportedIdentifier'),
    ([{'type': 'dns', 'value': '10.0.0.5'}], 'rejectedIdentifier'),
    ([{'type': 'dns', 'value': 'intranet'}], 'rejectedIdentifier'),
    ([{'type': 'dns', 'value': 'web1.corp.example.com/../x'}], 'rejectedIdentifier'),
    ([{'type': 'dns', 'value': 'a.*.corp.example.com'}], 'rejectedIdentifier'),
    ([{'type': 'dns', 'value': None}], 'rejectedIdentifier'),
    ([], 'malformed'),
    ('web1.corp.example.com', 'malformed'),
])
def test_malformed_names_are_refused(registered, identifiers, kind):
    response = registered.post(registered.url('new-order'), {'identifiers': identifiers})

    assert error(response) == kind


def test_orders_are_limited(registered, settings):
    settings.ACME_ORDERS_PER_ACCOUNT_PER_HOUR = 1
    registered.order('web1.corp.example.com')
    response = registered.order('web1.corp.example.com')

    assert (response.status_code, error(response), response['Retry-After']) == (429, 'rateLimited', '600')


# -----------------------------------------------------------------------------
# Proof of control
# -----------------------------------------------------------------------------
def test_a_failed_check_ends_the_order(registered, checks):
    checks.fail = 'web1.corp.example.com did not answer the check with the expected value'
    order = registered.order('web1.corp.example.com')
    challenge = registered.prove(order)[0].json()

    assert challenge['status'] == 'invalid'
    assert challenge['error']['type'] == ERROR + 'unauthorized'
    assert registered.post(order['Location']).json()['status'] == 'invalid'
    _, csr = make_csr(['web1.corp.example.com'])
    response = registered.finalize(order, csr)
    assert (response.status_code, error(response)) == (403, 'orderNotReady')
    assert not Certificate.objects.exists()


def test_nothing_is_issued_without_proof(registered, checks):
    order = registered.order('web1.corp.example.com')
    _, csr = make_csr(['web1.corp.example.com'])

    assert error(registered.finalize(order, csr)) == 'orderNotReady'
    assert checks.http == [] and not Certificate.objects.exists()


def test_reading_a_challenge_does_not_run_it(registered, checks):
    order = registered.order('web1.corp.example.com')
    authorization = registered.post(order.json()['authorizations'][0]).json()

    assert registered.post(authorization['challenges'][0]['url']).json()['status'] == 'pending'
    assert checks.http == []


def test_proof_is_not_carried_over_to_another_order(registered, checks):
    registered.issue('web1.corp.example.com')
    order = registered.order('web1.corp.example.com')

    assert order.json()['status'] == 'pending'
    assert registered.post(order.json()['authorizations'][0]).json()['status'] == 'pending'


def test_an_order_expires(registered, checks):
    order = registered.order('web1.corp.example.com')
    registered.prove(order)

    with freeze_time(timezone.now() + timedelta(hours=1, minutes=1)):
        fresh = AcmeClient(Issuer.objects.get())
        fresh.key, fresh.jwk, fresh.kid = registered.key, registered.jwk, registered.kid
        assert fresh.post(order['Location']).json()['status'] == 'invalid'


def test_a_check_that_never_finished_is_given_up_on(registered, checks, monkeypatch):
    monkeypatch.setattr(validation, 'start', lambda challenge_id: None)  # as if its thread had died
    order = registered.order('web1.corp.example.com')
    assert registered.prove(order)[0].json()['status'] == 'processing'

    Challenge.objects.filter(status='processing').update(started_at=timezone.now() - timedelta(minutes=3))

    assert registered.post(order['Location']).json()['status'] == 'invalid'


# -----------------------------------------------------------------------------
# The certificate request
# -----------------------------------------------------------------------------
def ready_order(client, *names):
    order = client.order(*names)
    client.prove(order)
    return order


@pytest.mark.parametrize('names', [
    ['web1.corp.example.com', 'web2.corp.example.com'],
    ['web2.corp.example.com'],
    ['web1.corp.example.com', x509.IPAddress(ipaddress.ip_address('10.0.0.5'))],
    ['web1.corp.example.com', x509.RFC822Name('root@corp.example.com')],
])
def test_the_request_must_match_the_order(registered, names):
    order = ready_order(registered, 'web1.corp.example.com')
    _, csr = make_csr(names)

    assert error(registered.finalize(order, csr)) == 'badCSR'
    assert not Certificate.objects.exists()


def test_a_common_name_outside_the_order_is_refused(registered):
    order = ready_order(registered, 'web1.corp.example.com')
    _, csr = make_csr(
        ['web1.corp.example.com'], subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'payroll.example.com')]),
    )

    assert error(registered.finalize(order, csr)) == 'badCSR'


def test_weak_and_reused_keys_are_refused(registered):
    order = ready_order(registered, 'web1.corp.example.com')
    _, weak = make_csr(['web1.corp.example.com'], key=rsa.generate_private_key(65537, 1024))
    _, reused = make_csr(['web1.corp.example.com'], key=registered.key)

    assert error(registered.finalize(order, weak)) == 'badCSR'
    assert error(registered.finalize(order, reused)) == 'badCSR'
    assert error(registered.post(order.json()['finalize'], {'csr': 'not-a-request'})) == 'badCSR'


def test_an_order_yields_one_certificate(registered):
    order = ready_order(registered, 'web1.corp.example.com')
    _, csr = make_csr(['web1.corp.example.com'])
    registered.finalize(order, csr)

    assert error(registered.finalize(order, csr)) == 'orderNotReady'
    assert Certificate.objects.count() == 1


def test_a_ca_that_cannot_sign_says_so(registered, ca):
    ca.private_key_pem_encrypted = ''
    ca.save()

    response = registered.order('web1.corp.example.com')

    assert (response.status_code, error(response)) == (503, 'serverInternal')


# -----------------------------------------------------------------------------
# Request integrity
# -----------------------------------------------------------------------------
def test_a_request_cannot_be_replayed(registered):
    url = registered.url('new-order')
    body = registered.envelope(url, {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})

    assert registered.send(url, body).status_code == 201
    response = registered.send(url, body)

    assert (response.status_code, error(response)) == (400, 'badNonce')
    assert response['Replay-Nonce']
    assert Order.objects.count() == 1


def test_nonces_must_be_ours_and_fresh(registered):
    url = registered.url('new-order')
    payload = {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]}

    registered.replay_nonce = jose.b64encode(b'x' * 36)
    assert error(registered.post(url, payload)) == 'badNonce'
    registered.replay_nonce = None
    with freeze_time(timezone.now() - timedelta(hours=2)):
        registered.replay_nonce = registered.http.head(registered.url('new-nonce'))['Replay-Nonce']
    assert error(registered.post(url, payload)) == 'badNonce'


def test_a_request_signed_for_another_url_is_refused(registered):
    body = registered.envelope(registered.url('new-account'), {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})

    response = registered.send(registered.url('new-order'), body)

    assert (response.status_code, error(response)) == (401, 'unauthorized')


def test_tampering_breaks_the_signature(registered):
    url = registered.url('new-order')
    body = registered.envelope(url, {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})
    body['payload'] = jose.b64encode(b'{"identifiers": [{"type": "dns", "value": "www.example.com"}]}')

    assert error(registered.send(url, body)) == 'malformed'
    assert not Order.objects.exists()


@pytest.mark.parametrize('algorithm', ['none', 'HS256', 'RS256', 'ES384'])
def test_the_algorithm_must_fit_the_key(registered, algorithm):
    url = registered.url('new-order')
    protected = {'alg': algorithm, 'nonce': registered.nonce(), 'url': url, 'kid': registered.kid}
    body = sign(registered.key, protected, {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})

    assert error(registered.send(url, body)) in ('badSignatureAlgorithm', 'malformed')
    assert not Order.objects.exists()


def test_requests_must_be_signed_json(registered):
    url = registered.url('new-order')
    body = registered.envelope(url, {})

    assert registered.send(url, body, content_type='application/json').status_code == 415
    assert registered.http.get(url).status_code == 405
    assert registered.send(url, {'protected': 'e30', 'payload': '', 'signature': ''}).status_code == 400
    assert registered.http.post(url, 'x' * 70000, content_type='application/jose+json').status_code == 413


def test_new_orders_need_an_account(client):
    response = client.post(client.url('new-order'), {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})

    assert error(response) == 'malformed'


def test_accounts_cannot_see_each_others_orders(registered, issuer, enrollment):
    order = registered.order('web1.corp.example.com')
    other = AcmeClient(issuer)
    other.register(enrollment)

    assert other.post(order['Location']).status_code == 404
    assert other.post(order.json()['authorizations'][0]).status_code == 404
    assert other.post(order.json()['finalize'], {'csr': 'AA'}).status_code == 404
    assert other.post(registered.kid).status_code == 403


def test_an_account_belongs_to_one_ca(registered, root, owner):
    other = Issuer.objects.create(ca=root, enabled=True)
    url = registered.url('new-order').replace(str(registered.ca_id), str(other.ca_id))

    response = registered.post(url, {'identifiers': [{'type': 'dns', 'value': 'web1.corp.example.com'}]})

    assert error(response) == 'accountDoesNotExist'


def test_acme_is_off_unless_turned_on(client, issuer, root):
    off = client.url('directory').replace(str(issuer.ca_id), str(root.id))
    assert client.http.get(off).status_code == 404

    Issuer.objects.update(enabled=False)
    assert client.http.get(client.url('directory')).status_code == 404


# -----------------------------------------------------------------------------
# Revoking
# -----------------------------------------------------------------------------
def encoded(certificate):
    return jose.b64encode(certificate.public_bytes(Encoding.DER))


def test_the_account_can_revoke_its_certificate(registered):
    leaf = registered.issue('web1.corp.example.com')[0]

    response = registered.post(registered.url('revoke-cert'), {'certificate': encoded(leaf), 'reason': 4})

    assert response.status_code == 200
    stored = Certificate.objects.get()
    assert (stored.status, stored.revocation_reason) == (CertificateStatus.REVOKED, 'superseded')
    assert AuditLog.objects.get(action=AuditLog.Action.CERT_REVOKED).details['method'] == 'acme'
    again = registered.post(registered.url('revoke-cert'), {'certificate': encoded(leaf)})
    assert error(again) == 'alreadyRevoked'


def test_the_certificate_key_can_revoke_it(registered, issuer):
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = registered.issue('web1.corp.example.com', key=key)[0]
    holder = AcmeClient(issuer, key)

    assert holder.post(holder.url('revoke-cert'), {'certificate': encoded(leaf), 'reason': 1}).status_code == 200
    assert Certificate.objects.get().revocation_reason == 'key_compromise'


def test_others_cannot_revoke(registered, issuer, enrollment):
    leaf = registered.issue('web1.corp.example.com')[0]
    other = AcmeClient(issuer)
    other.register(enrollment)
    stranger = AcmeClient(issuer)

    assert other.post(other.url('revoke-cert'), {'certificate': encoded(leaf)}).status_code == 403
    assert stranger.post(stranger.url('revoke-cert'), {'certificate': encoded(leaf)}).status_code == 403
    assert error(registered.post(registered.url('revoke-cert'), {'certificate': encoded(leaf), 'reason': 2})) == 'badRevocationReason'
    assert Certificate.objects.get().status == CertificateStatus.ACTIVE


def test_certificates_issued_by_hand_cannot_be_revoked_here(registered, ca, owner):
    leaf = registered.issue('web1.corp.example.com')[0]
    Order.objects.update(certificate=None)  # as if it had been issued in the web interface

    response = registered.post(registered.url('revoke-cert'), {'certificate': encoded(leaf)})

    assert response.status_code == 403
    CertificateFactory(ca=make_ca('Unrelated'), created_by=owner)
    assert not Certificate.objects.filter(status=CertificateStatus.REVOKED).exists()
