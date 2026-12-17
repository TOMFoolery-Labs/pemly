"""Unit tests for the container health endpoint."""

import json
from unittest.mock import patch

from django.urls import reverse


class TestHealthEndpoint:
    """Tests for /healthz."""

    def test_reports_ok_when_database_reachable(self, client, db):
        response = client.get('/healthz')

        assert response.status_code == 200
        payload = json.loads(response.content)
        assert payload['status'] == 'ok'
        assert payload['database'] == 'ok'

    def test_requires_no_authentication(self, client, db):
        """The runtime polls this without credentials, so it must not redirect."""
        response = client.get('/healthz')

        assert response.status_code == 200

    def test_returns_503_when_database_unreachable(self, client, db):
        with patch('core.views.health._database_ok', return_value=False):
            response = client.get('/healthz')

        assert response.status_code == 503
        payload = json.loads(response.content)
        assert payload['status'] == 'error'
        assert payload['database'] == 'error'

    def test_is_resolvable_by_name(self):
        assert reverse('healthz') == '/healthz'

    def test_is_not_cached(self, client, db):
        """A cached health response would hide a failing container."""
        response = client.get('/healthz')

        assert 'no-cache' in response.headers.get('Cache-Control', '')
