"""
Liveness/readiness endpoint for container orchestration.

Deliberately unauthenticated and cheap: it is polled by the container runtime every
few seconds. The database is the only requirement. An HSM or KMS is
deliberately not probed from here: it would be contacted every few seconds, and the web
UI is still usable while one is unreachable. The settings page shows their status.
"""

import logging

from django.core import signing
from django.db import connection
from django.http import JsonResponse
from django.views.decorators.cache import never_cache

from core.utils import get_client_ip

logger = logging.getLogger(__name__)

# `manage.py check_proxy` signs a token into this header to be told how its request looked
# on arrival. Only something holding the server's SECRET_KEY can make one, so the public
# endpoint reveals nothing new.
PROXY_CHECK_HEADER = 'X-Pemly-Check'
PROXY_CHECK_SALT = 'pemly.check_proxy'
PROXY_CHECK_MAX_AGE = 60


def _database_ok() -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchone()
        return True
    except Exception as exc:
        logger.warning(f"Health check: database unreachable: {exc}")
        return False


def _proxy_report(request) -> dict | None:
    token = request.headers.get(PROXY_CHECK_HEADER)
    if not token:
        return None
    try:
        signing.TimestampSigner(salt=PROXY_CHECK_SALT).unsign(token, max_age=PROXY_CHECK_MAX_AGE)
    except signing.BadSignature:
        return None
    return {
        'host': request.META.get('HTTP_HOST', ''),
        'secure': request.is_secure(),
        'forwarded_for': request.META.get('HTTP_X_FORWARDED_FOR', ''),
        'client_ip': get_client_ip(request),
    }


@never_cache
def healthz(request):
    """Return 200 when the app can serve traffic, 503 otherwise."""
    database = _database_ok()
    payload = {
        'status': 'ok' if database else 'error',
        'database': 'ok' if database else 'error',
    }
    report = _proxy_report(request)
    if report is not None:
        payload['proxy'] = report
    return JsonResponse(payload, status=200 if database else 503)
