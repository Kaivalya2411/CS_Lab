# database/__init__.py
# Exposes get_connection helpers for easy import in blueprints.

from .db_vulnerable import get_connection as vuln_conn, init as init_vuln_db
from .db_secure     import get_connection as secure_conn, init as init_secure_db

__all__ = ['vuln_conn', 'secure_conn', 'init_vuln_db', 'init_secure_db']
