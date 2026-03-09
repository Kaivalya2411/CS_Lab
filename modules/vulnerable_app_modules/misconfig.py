"""
modules/vulnerable_app_modules/misconfig.py
VULNERABILITY: Security Misconfiguration — A05:2021
  - DEBUG=True exposes interactive debugger and full stack traces
  - Hardcoded SECRET_KEY = 'secret123'
  - /config leaks SECRET_KEY and all environment variables
  - /debug leaks app internals, file paths, loaded modules, session data
  - /backup serves raw SQLite database file for download
EXPLOIT:
  GET /config  → dumps SECRET_KEY, DB path, all os.environ
  GET /debug   → dumps loaded modules, sys.path, session data
  GET /backup  → downloads complete database (all users, notes, PII)
"""
import os, sys, sqlite3
from flask import Blueprint, render_template, session, send_file, current_app, jsonify

misconfig_bp = Blueprint('misconfig', __name__)


@misconfig_bp.route('/config')
def config_page():
    """
    VULNERABILITY: Exposes app configuration including SECRET_KEY and env vars.
    Never expose configuration endpoints in production.
    """
    # !! VULNERABLE !! — leaks secret key and full environment
    info = {
        'SECRET_KEY':    current_app.secret_key,
        'DEBUG':         str(current_app.debug),
        'DATABASE':      current_app.config.get('VULN_DB', ''),
        'ENVIRONMENT':   dict(os.environ),
        'PYTHON_VERSION': sys.version,
    }
    return jsonify(info)


@misconfig_bp.route('/debug')
def debug_page():
    """
    VULNERABILITY: Exposes app internals — loaded modules, file paths, session.
    """
    info = {
        'session_data':    dict(session),
        'sys_path':        sys.path,
        'loaded_modules':  list(sys.modules.keys()),
        'working_dir':     os.getcwd(),
        'app_root':        current_app.root_path,
        'registered_routes': [str(r) for r in current_app.url_map.iter_rules()],
    }
    return render_template('vulnerable/debug.html', info=info)


@misconfig_bp.route('/backup')
def backup():
    """
    VULNERABILITY: Serves raw SQLite database — all users, passwords, PII.
    """
    db_path = current_app.config.get('VULN_DB', 'vulnlab.db')
    # !! VULNERABLE !! — no auth, no rate limit, serves entire DB
    return send_file(
        db_path,
        as_attachment=True,
        download_name='backup.db',
        mimetype='application/octet-stream'
    )
