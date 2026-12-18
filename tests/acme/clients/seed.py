"""
Set up what the client tests need: a root, an issuing CA with ACME turned on, and an
enrollment key. Prints what the clients must be told. Run through manage.py shell.
"""

import json
from datetime import timedelta

from cryptography import x509
from django.contrib.auth.models import User

from acme.models import EnrollmentKey, Issuer
from core.models import CertificateAuthority
from core.signing import issuer as signer


def make_ca(name, parent=None):
    key = signer.generate_private_key('ecdsa', 256)
    subject = signer.build_subject(name, organization='Pemly client tests')
    if parent is None:
        pem = signer.create_root_certificate(key, subject, timedelta(days=3650))
    else:
        pem = signer.sign_intermediate(parent, signer.create_csr(key, subject), 0, timedelta(days=1825))
    parsed = x509.load_pem_x509_certificate(pem.encode())
    ca = CertificateAuthority(
        name=name, common_name=name, organization='Pemly client tests', country='US', state='Minnesota',
        locality='Minneapolis', ca_type='intermediate' if parent else 'root', parent=parent, status='active',
        key_algorithm='ecdsa', key_size=256, certificate_pem=pem, serial_number=format(parsed.serial_number, 'x'),
        not_before=parsed.not_valid_before_utc, not_after=parsed.not_valid_after_utc, created_by=owner,
    )
    ca.set_private_key(signer.private_key_to_pem(key))
    ca.save()
    return ca


owner = User.objects.order_by('date_joined').first()
root = make_ca('Client Test Root')
issuing = make_ca('Client Test Issuing CA', root)
acme = Issuer.objects.create(ca=issuing, enabled=True)
key, secret = EnrollmentKey.generate(issuer=acme, name='Client tests', allowed_names=['*.acme.test'], created_by=owner)
print('SEED ' + json.dumps({'ca': str(issuing.id), 'kid': key.key_id, 'secret': secret, 'root': root.certificate_pem}))
