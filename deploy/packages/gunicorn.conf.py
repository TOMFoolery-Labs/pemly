"""gunicorn settings for the Linux packages. Change them in /etc/pemly/pemly.env."""

import os

from dotenv import load_dotenv

load_dotenv(os.environ['PEMLY_ENV_FILE'])

bind = os.environ.get('PEMLY_LISTEN') or '127.0.0.1:8000'
workers = int(os.environ.get('PEMLY_WORKERS') or '3')
worker_class = 'gthread'
threads = 4
timeout = 120
accesslog = '-'
errorlog = '-'
# Show the visitor's address, which the proxy passes on, rather than the proxy's own.
access_log_format = '%({x-forwarded-for}i)s "%(r)s" %(s)s %(b)s'
