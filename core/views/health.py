"""
Liveness/readiness endpoint for container orchestration.

Deliberately unauthenticated and cheap: it is polled by the container runtime every
few seconds. The database is the only requirement. An HSM or KMS is
deliberately not probed from here: it would be contacted every few seconds, and the web
UI is still usable while one is unreachable. The settings page shows their status.
"""

import logging

from django.db import connection
from django.http import JsonResponse
from django.views.decorators.cache import never_cache

logger = logging.getLogger(__name__)


def _database_ok() -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchone()
        return True
    except Exception as exc:
        logger.warning(f"Health check: database unreachable: {exc}")
        return False


@never_cache
def healthz(request):
    """Return 200 when the app can serve traffic, 503 otherwise."""
    database = _database_ok()
    payload = {
        'status': 'ok' if database else 'error',
        'database': 'ok' if database else 'error',
    }
    return JsonResponse(payload, status=200 if database else 503)
