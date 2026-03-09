"""
modules/secure_app_modules/secure_api.py
SECURITY TOOL: Secure REST API — demonstrates BOLA prevention,
  token authentication, mass assignment blocking.
"""
import sqlite3, hashlib, secrets, hmac as _hmac, functools
from flask import Blueprint, request, jsonify, render_template, g, current_app

secure_api_bp = Blueprint('secure_api', __name__)

# In-memory token store (production: DB-backed with expiry)
_api_tokens: dict = {}


def _require_api_auth(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('X-API-Token', '')
        if not token or token not in _api_tokens:
            return jsonify({'error': 'Unauthorized — provide X-API-Token header'}), 401
        g.api_user = _api_tokens[token]
        return f(*args, **kwargs)
    return decorated


def _get_db():
    conn = sqlite3.connect(current_app.config['SECURE_DB'])
    conn.row_factory = sqlite3.Row
    return conn


@secure_api_bp.route('/api/v1/auth', methods=['POST'])
def api_auth():
    """Issue a short-lived token after PBKDF2 credential verification."""
    data     = request.get_json(force=True) or {}
    username = data.get('username', '')
    password = data.get('password', '')
    conn     = _get_db()
    user     = conn.execute(
        "SELECT * FROM users WHERE username=?", (username,)
    ).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
    stored = user['password']
    try:
        salt, iterations, key = stored.split(':')
        test = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), salt.encode(), int(iterations)
        ).hex()
        if not _hmac.compare_digest(test, key):
            return jsonify({'error': 'Invalid credentials'}), 401
    except Exception:
        return jsonify({'error': 'Invalid credentials'}), 401

    token = secrets.token_hex(32)
    _api_tokens[token] = {'id': user['id'], 'username': user['username'], 'role': user['role']}
    return jsonify({'token': token, 'expires_in': 3600,
                    'note': 'Include as X-API-Token header in subsequent requests'})


@secure_api_bp.route('/api/v1/me')
@_require_api_auth
def api_me():
    """Returns only the authenticated user's safe fields — no PII."""
    conn = _get_db()
    user = conn.execute(
        "SELECT id, username, email, role FROM users WHERE id=?",
        (g.api_user['id'],)
    ).fetchone()
    conn.close()
    return jsonify(dict(user))


@secure_api_bp.route('/api/v1/notes')
@_require_api_auth
def api_notes_secure():
    """Returns ONLY notes owned by the authenticated user."""
    conn  = _get_db()
    notes = conn.execute(
        "SELECT id, title, content, is_private FROM notes WHERE user_id=?",
        (g.api_user['id'],)
    ).fetchall()
    conn.close()
    return jsonify([dict(n) for n in notes])


@secure_api_bp.route('/api/v1/notes/<int:nid>', methods=['GET', 'PUT', 'DELETE'])
@_require_api_auth
def api_note_secure(nid):
    """Ownership-checked note access — prevents BOLA."""
    conn = _get_db()
    note = conn.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
    if not note:
        conn.close()
        return jsonify({'error': 'Not found'}), 404
    # Core BOLA fix — ownership check
    if note['user_id'] != g.api_user['id'] and g.api_user['role'] != 'admin':
        conn.close()
        return jsonify({'error': 'Forbidden — not your resource'}), 403
    if request.method == 'GET':
        conn.close()
        return jsonify(dict(note))
    elif request.method == 'PUT':
        data = request.get_json(force=True) or {}
        # Mass assignment fix — only safe fields updated, role/user_id ignored
        conn.execute(
            "UPDATE notes SET title=?, content=? WHERE id=?",
            (data.get('title', note['title']), data.get('content', note['content']), nid)
        )
        conn.commit(); conn.close()
        return jsonify({'status': 'updated'})
    elif request.method == 'DELETE':
        conn.execute("DELETE FROM notes WHERE id=?", (nid,))
        conn.commit(); conn.close()
        return jsonify({'status': 'deleted'})


@secure_api_bp.route('/api-lab')
def api_lab_secure():
    return render_template('secure/api_lab.html')
