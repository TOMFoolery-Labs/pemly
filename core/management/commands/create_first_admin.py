"""
Create the first administrator on an empty install.

Does nothing once any user exists, so running it on every start or after an upgrade can
neither reset a password nor resurrect a deleted account.
"""

import os
import secrets

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Create the first administrator if there are no users yet, and print its password once."

    def add_arguments(self, parser):
        parser.add_argument('--username', default=os.environ.get('PEMLY_ADMIN_USERNAME') or 'admin')
        parser.add_argument('--email', default=os.environ.get('PEMLY_ADMIN_EMAIL', ''))

    def handle(self, *args, **options):
        if User.objects.exists():
            return

        # Taken from the environment only: an argument would show up in the process list.
        password = os.environ.get('PEMLY_ADMIN_PASSWORD', '')
        generated = not password
        if generated:
            # ~32 characters; well beyond what Django's validators want.
            password = secrets.token_urlsafe(24)

        User.objects.create_superuser(
            username=options['username'], email=options['email'], password=password
        )

        banner = '=' * 68
        lines = [
            banner,
            '  Pemly: created the first administrator account',
            f"  username: {options['username']}",
        ]
        if generated:
            lines += [
                f'  password: {password}',
                '',
                '  This password is shown once and is not stored anywhere else.',
                '  Change it after your first login.',
            ]
        else:
            lines.append('  password: (from PEMLY_ADMIN_PASSWORD)')
        lines.append(banner)
        self.stdout.write('\n'.join(lines))
        self.stdout.flush()
