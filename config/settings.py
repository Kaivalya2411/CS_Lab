"""
config/settings.py
─────────────────────────────────────────────────────────────────────────────
Configuration for both VulnLab applications.

Usage:
    from config.settings import VulnerableConfig, SecureConfig
    app.config.from_object(VulnerableConfig)

Environment variables override defaults for secure app.
─────────────────────────────────────────────────────────────────────────────
"""
import os
import secrets

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BaseConfig:
    """Shared defaults."""
    TESTING                  = False
    TEMPLATES_AUTO_RELOAD    = True
    MAX_CONTENT_LENGTH       = 16 * 1024 * 1024   # 16 MB upload limit
    UPLOAD_FOLDER            = os.path.join(_BASE_DIR, 'uploads')


class VulnerableConfig(BaseConfig):
    """
    !! INTENTIONALLY INSECURE — for education only !!
    Every weakness here is a teaching point.
    """
    # VULNERABILITY: hardcoded weak secret — trivially brute-forced with flask-unsign
    SECRET_KEY               = "secret123"

    # VULNERABILITY: debug mode leaks stack traces and interactive debugger
    DEBUG                    = True

    # VULNERABILITY: no HTTPS enforcement, cookies readable by JS
    SESSION_COOKIE_SECURE    = False
    SESSION_COOKIE_HTTPONLY  = False      # allows JS document.cookie access
    SESSION_COOKIE_SAMESITE  = None

    VULN_DB                  = os.path.join(_BASE_DIR, "vulnlab.db")
    PORT                     = 5000


class SecureConfig(BaseConfig):
    """
    ✓ Production-grade security settings.
    """
    # Read from environment; fall back to a random token generated at startup.
    # A random token means sessions invalidate on restart — use a persistent
    # env var in real deployments.
    SECRET_KEY               = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

    DEBUG                    = False

    # ✓ Cookies inaccessible to JavaScript
    SESSION_COOKIE_HTTPONLY  = True
    # ✓ Cookies only sent over HTTPS (set True behind TLS terminator)
    SESSION_COOKIE_SECURE    = os.environ.get('HTTPS_ENABLED', 'false').lower() == 'true'
    # ✓ Prevents CSRF via cross-site requests
    SESSION_COOKIE_SAMESITE  = 'Lax'

    SECURE_DB                = os.path.join(_BASE_DIR, "vulnlab_secure.db")
    PORT                     = int(os.environ.get('SECURE_PORT', 5001))

    # Rate limiting thresholds
    MAX_LOGIN_ATTEMPTS       = 5
    LOCKOUT_SECONDS          = 900   # 15 minutes


class TestConfig(BaseConfig):
    """Used by the test suite — in-memory DBs, CSRF disabled."""
    TESTING                  = True
    SECRET_KEY               = "test-secret-not-for-production"
    DEBUG                    = True
    WTF_CSRF_ENABLED         = False
    VULN_DB                  = ":memory:"
    SECURE_DB                = ":memory:"
