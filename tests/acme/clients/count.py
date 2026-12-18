"""Print what the server recorded, for the client tests to compare with what they did."""

import json

from acme.models import Account
from core.models import AuditLog, Certificate

certificates = Certificate.objects.filter(acme_orders__isnull=False).distinct()
print('COUNT ' + json.dumps({
    'accounts': Account.objects.count(),
    'certificates': certificates.count(),
    'revoked': certificates.filter(status='revoked').count(),
    'renewals': certificates.filter(renewed_from__isnull=False).count(),
    'names': sorted({name for certificate in certificates for name in certificate.san_dns_names}),
    'audited': AuditLog.objects.filter(details__generation_method='acme').count(),
}))
