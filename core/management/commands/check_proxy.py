"""
Check that the reverse proxy in front of Pemly is set up correctly.

Visits the public URL the way a browser would and asks Pemly how the request looked when it
arrived. Wrong proxy headers are otherwise hard to spot: they show up as redirect loops,
rejected forms, or an audit log full of the proxy's own address.
"""

import http.client
import json
import os
import socket
import ssl
from urllib.parse import urlsplit

from django.core import signing
from django.core.management.base import BaseCommand, CommandError
from django.urls import reverse

from core.views.health import PROXY_CHECK_HEADER, PROXY_CHECK_SALT

# A documentation address (RFC 5737) that can never be a real visitor. If Pemly believes
# it, the proxy is letting visitors choose the address written to the audit log.
FORGED_ADDRESS = '192.0.2.123'
TIMEOUT = 15


class Command(BaseCommand):
    help = "Check that the reverse proxy serves Pemly over HTTPS and sends the right headers."

    def add_arguments(self, parser):
        parser.add_argument('--url', help="Public address. Defaults to https://PEMLY_DOMAIN.")

    def ok(self, message):
        self.stdout.write(f'  ok    {message}')

    def warn(self, message):
        self.stdout.write(self.style.WARNING(f'  WARN  {message}'))

    def fail(self, message):
        self.failures += 1
        self.stdout.write(self.style.ERROR(f'  FAIL  {message}'))

    def get(self, path, headers=None, secure=True, context=None):
        if secure:
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=TIMEOUT, context=context
            )
        else:
            connection = http.client.HTTPConnection(self.host, 80, timeout=TIMEOUT)
        try:
            connection.request('GET', path, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.getheader('Location', ''), response.read()
        finally:
            connection.close()

    def handle(self, *args, **options):
        self.failures = 0
        domain = os.environ.get('PEMLY_DOMAIN', '')
        url = options['url'] or (f'https://{domain}' if domain else '')
        parts = urlsplit(url)
        if parts.scheme != 'https' or not parts.hostname:
            raise CommandError("Give the public address with --url https://..., or set PEMLY_DOMAIN.")
        self.host, self.port = parts.hostname, parts.port or 443

        self.stdout.write(f'Checking {url}')
        self.run_checks()
        if self.failures:
            raise CommandError(f'{self.failures} problem(s) found.')
        self.stdout.write(self.style.SUCCESS('The proxy is set up correctly.'))

    def run_checks(self):
        try:
            socket.getaddrinfo(self.host, self.port)
        except OSError:
            self.fail(f'{self.host} does not resolve. Add it to DNS, or to /etc/hosts to test.')
            return

        context = self.check_tls()
        if context is None:
            return
        if self.check_headers(context):
            self.check_login(context)
        self.check_redirect()
        self.check_revocation()

    def check_tls(self):
        """Return a context that can connect, or None if nothing serves HTTPS."""
        context = ssl.create_default_context()
        try:
            self.get('/healthz', context=context)
            self.ok('HTTPS works and the certificate is trusted')
            return context
        except ssl.SSLCertVerificationError as exc:
            self.warn(
                f'HTTPS works, but this server does not trust the certificate ({exc.verify_message}). '
                'Expected if it is self-signed or from a CA this server does not know.'
            )
            return ssl._create_unverified_context()
        except (OSError, http.client.HTTPException) as exc:
            self.fail(
                f'Nothing answers HTTPS on {self.host} port {self.port} ({exc}). '
                'Set up a reverse proxy: see /usr/share/pemly/proxy.'
            )
            return None

    def check_headers(self, context) -> bool:
        token = signing.TimestampSigner(salt=PROXY_CHECK_SALT).sign('check')
        headers = {
            PROXY_CHECK_HEADER: token,
            'X-Forwarded-For': FORGED_ADDRESS,
            'X-Forwarded-Proto': 'http',
        }
        try:
            status, _, body = self.get('/healthz', headers, context=context)
        except (OSError, http.client.HTTPException) as exc:
            self.fail(f'The connection broke before Pemly answered ({exc}).')
            return False
        if status in (502, 504):
            self.fail(
                f'The proxy cannot reach Pemly (HTTP {status}). Check the address it forwards to. '
                'On Red Hat systems, SELinux may be blocking it: setsebool -P httpd_can_network_connect on'
            )
            return False
        if status == 400:
            self.fail('Pemly rejected the host name. The proxy must pass on the original Host header.')
            return False
        try:
            report = json.loads(body)['proxy']
        except (ValueError, KeyError, TypeError):
            self.fail(f'{self.host} is not served by this Pemly server (HTTP {status}).')
            return False
        self.ok('The proxy reaches this Pemly server')

        if report['host'].split(':')[0].lower() == self.host.lower():
            self.ok('Host header is passed on')
        else:
            self.fail(f"The proxy sends Host: {report['host']}. It must pass on the original, {self.host}.")

        if report['secure']:
            self.ok('X-Forwarded-Proto is set')
        else:
            self.fail('The proxy must set X-Forwarded-Proto to https, replacing any value the visitor sent.')

        hops = [hop.strip() for hop in report['forwarded_for'].split(',') if hop.strip()]
        if not hops:
            self.fail("The proxy must set X-Forwarded-For, or the audit log records the proxy's address.")
        elif hops[-1] == FORGED_ADDRESS:
            self.fail(
                'The proxy passes on X-Forwarded-For unchanged, so visitors can forge the address in '
                "the audit log. It must set or append the visitor's real address."
            )
        else:
            self.ok(f"X-Forwarded-For is set (the audit log would record this visit as {report['client_ip']})")
        return True

    def check_login(self, context):
        try:
            status, location, _ = self.get(reverse('accounts:login'), context=context)
        except (OSError, http.client.HTTPException) as exc:
            self.fail(f'The login page did not load ({exc}).')
            return
        if status == 200:
            self.ok('The login page loads')
        elif location:
            self.fail(f'The login page redirects to {location}, which usually means a redirect loop.')
        else:
            self.fail(f'The login page returned HTTP {status}.')

    def check_revocation(self):
        """Certificates point at the CRL over plain HTTP, so it has to be served there."""
        if self.port != 443:
            return
        try:
            status, location, body = self.get('/crl/', secure=False)
        except (OSError, http.client.HTTPException):
            self.warn(
                'Nothing answers on port 80. Certificates tell clients to fetch the revocation list '
                'from http://, so clients that check revocation will not be able to.'
            )
            return
        # Pemly answers with the list itself, or with this when there is no CA yet.
        if (status == 200 and body[:1] == b'0') or (status == 404 and b'No CA configured' in body):
            self.ok('The revocation list and OCSP are served over plain http://')
        else:
            self.warn(
                f'http://{self.host}/crl/ returned HTTP {status}, not the revocation list. Certificates '
                'tell clients to fetch it over plain http://, and clients that check revocation do not '
                'follow a redirect to HTTPS. Let /crl/, /ca/.../crl/ and /ocsp/ through on port 80: see '
                'the examples in /usr/share/pemly/proxy, or run the setup script again.'
            )

    def check_redirect(self):
        if self.port != 443:
            return
        try:
            status, location, _ = self.get('/', secure=False)
        except (OSError, http.client.HTTPException):
            self.warn('Nothing answers on port 80, so http:// links will not redirect to HTTPS.')
            return
        if status in (301, 302, 307, 308) and location.startswith('https://'):
            self.ok('http:// redirects to https://')
        else:
            self.warn(f'http:// returned HTTP {status} instead of redirecting to https://.')
