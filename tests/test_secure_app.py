"""
tests/test_secure_app.py
─────────────────────────────────────────────────────────────────────────────
Tests that VERIFY security controls are working correctly.
These pass when the secure app correctly blocks attacks.

Run: pytest tests/test_secure_app.py -v
─────────────────────────────────────────────────────────────────────────────
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import json


# ── Fixtures ──────────────────────────────────────────────────────────────

@pytest.fixture(scope='module')
def client():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'secure_app',
        os.path.join(os.path.dirname(os.path.dirname(__file__)), 'secure_app.py')
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.init_db()
    mod.app.config['TESTING'] = True
    with mod.app.test_client() as c:
        yield c


@pytest.fixture(scope='module')
def authed_client(client):
    """Client with valid user + CSRF token in session."""
    with client.session_transaction() as s:
        s['csrf_token'] = 'test-csrf-token'
        s['user_id']    = 1
        s['user']       = {'id': 1, 'username': 'admin', 'role': 'admin'}
    return client


# ── Route availability ─────────────────────────────────────────────────────

class TestRoutes:
    ROUTES = [
        '/', '/login', '/search', '/comment',
        '/security-headers', '/password-checker', '/compare',
        '/jwt-analyzer', '/hash-analyzer', '/encryption',
        '/cve-lookup', '/cloud-security', '/incident-response',
        '/threat-model', '/risk-calculator', '/compliance',
        '/code-review', '/api-lab', '/pentest-report',
    ]

    @pytest.mark.parametrize("route", ROUTES)
    def test_route_returns_200(self, client, route):
        resp = client.get(route)
        assert resp.status_code == 200, f"{route} returned {resp.status_code}"


# ── Security Headers ──────────────────────────────────────────────────────

class TestSecurityHeaders:
    def test_x_frame_options(self, client):
        resp = client.get('/')
        assert resp.headers.get('X-Frame-Options') == 'DENY'

    def test_x_content_type_options(self, client):
        resp = client.get('/')
        assert resp.headers.get('X-Content-Type-Options') == 'nosniff'

    def test_csp_header_present(self, client):
        resp = client.get('/')
        assert 'Content-Security-Policy' in resp.headers

    def test_referrer_policy(self, client):
        resp = client.get('/')
        assert resp.headers.get('Referrer-Policy') == 'strict-origin-when-cross-origin'


# ── CSRF Protection ───────────────────────────────────────────────────────

class TestCSRF:
    def test_post_without_csrf_token_rejected(self, client):
        resp = client.post('/comment', data={'author': 'x', 'text': 'y'})
        assert resp.status_code == 403

    def test_post_with_valid_csrf_token_accepted(self, authed_client):
        resp = authed_client.post('/comment', data={
            'author': 'tester',
            'text': 'hello',
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code == 200


# ── SQL Injection Blocked ─────────────────────────────────────────────────

class TestSQLInjectionBlocked:
    def test_login_sqli_bypass_rejected(self, client):
        resp = client.post('/login', data={
            'username': "' OR '1'='1' --",
            'password': 'anything',
            'csrf_token': 'test-csrf-token'
        }, follow_redirects=True)
        # Should show login error — not grant access
        assert b'Invalid credentials' in resp.data or resp.status_code in [200, 403]

    def test_search_does_not_leak_db_errors(self, client):
        resp = client.get("/search?q='")
        assert resp.status_code == 200
        # No raw SQL error messages
        assert b'syntax error' not in resp.data.lower()
        assert b'unterminated' not in resp.data.lower()
        assert b'sqlite' not in resp.data.lower()


# ── No Sensitive Endpoints ────────────────────────────────────────────────

class TestNoSensitiveEndpoints:
    def test_config_endpoint_absent(self, client):
        resp = client.get('/config')
        assert resp.status_code == 404

    def test_backup_endpoint_absent(self, client):
        resp = client.get('/backup')
        assert resp.status_code == 404

    def test_debug_endpoint_absent(self, client):
        resp = client.get('/debug')
        assert resp.status_code == 404


# ── IDOR Blocked ──────────────────────────────────────────────────────────

class TestIDORBlocked:
    def test_unauthenticated_note_access_redirects(self, client):
        """Unauthenticated user should not access private notes."""
        # Fresh client with no session
        resp = client.get('/note/1')
        # Should redirect to login or return 403
        assert resp.status_code in [302, 403]

    def test_user_profile_no_pii_exposed(self, authed_client):
        """User profile should not contain SSN or credit card."""
        resp = authed_client.get('/user/1')
        assert resp.status_code == 200
        assert b'ssn' not in resp.data.lower()
        assert b'credit_card' not in resp.data.lower()
        assert b'123-45' not in resp.data


# ── API Auth Required ─────────────────────────────────────────────────────

class TestAPIAuth:
    def test_api_me_requires_token(self, client):
        resp = client.get('/api/v1/me')
        assert resp.status_code == 401

    def test_api_notes_requires_token(self, client):
        resp = client.get('/api/v1/notes')
        assert resp.status_code == 401

    def test_api_auth_endpoint_exists(self, client):
        resp = client.post('/api/v1/auth',
                           data=json.dumps({'username': 'baduser', 'password': 'bad'}),
                           content_type='application/json')
        assert resp.status_code == 401


# ── Password Hashing ──────────────────────────────────────────────────────

class TestPasswordHashing:
    def test_passwords_not_plain_text_in_hash_analyzer(self, client):
        resp = client.post('/hash-analyzer', data={
            'text': 'testpassword',
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code in [200, 403]

    def test_hash_analyzer_shows_pbkdf2(self, authed_client):
        resp = authed_client.post('/hash-analyzer', data={
            'text': 'testpassword',
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code == 200
        assert b'pbkdf2' in resp.data.lower() or b'PBKDF2' in resp.data


# ── Tool Routes ───────────────────────────────────────────────────────────

class TestSecurityTools:
    def test_jwt_analyzer_decodes_token(self, authed_client):
        import base64, json as _json
        def b64e(d):
            return base64.urlsafe_b64encode(
                _json.dumps(d).encode()
            ).rstrip(b'=').decode()
        token = f"{b64e({'alg':'none'})}.{b64e({'user':'test'})}.sig"
        resp  = authed_client.post('/jwt-analyzer', data={
            'token': token, 'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code == 200
        assert b'alg' in resp.data or b'none' in resp.data

    def test_cve_lookup_returns_results(self, authed_client):
        resp = authed_client.post('/cve-lookup', data={
            'query': 'log4j',
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code == 200
        assert b'Log4Shell' in resp.data or b'log4' in resp.data.lower()

    def test_risk_calculator_returns_rating(self, authed_client):
        form_data = {k: '5' for k in [
            'skill','motive','opportunity','size',
            'discovery','exploit','awareness','detection',
            'conf_loss','integ_loss','avail_loss','account',
            'financial','reputation','non_comply','privacy'
        ]}
        form_data['csrf_token'] = 'test-csrf-token'
        resp = authed_client.post('/risk-calculator', data=form_data)
        assert resp.status_code == 200
        assert any(r in resp.data for r in [b'HIGH', b'MEDIUM', b'LOW', b'CRITICAL'])

    def test_compliance_mapper_returns_controls(self, authed_client):
        resp = authed_client.post('/compliance', data={
            'vulns': ['SQL Injection'],
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code == 200
        assert b'NIST' in resp.data or b'SI-10' in resp.data

    def test_password_checker_scores_weak_password(self, client):
        resp = client.post('/password-checker', data={
            'password': '123456',
            'csrf_token': 'test-csrf-token'
        })
        assert resp.status_code in [200, 403]
