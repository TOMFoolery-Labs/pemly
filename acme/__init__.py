"""
An ACME server (RFC 8555), so that certbot, Caddy, acme.sh, cert-manager and similar clients
can get and renew certificates on their own.

A client needs two things before it is issued a certificate: an enrollment key that an
administrator created, which says which names it may ask for, and proof that it controls
each name.
"""
