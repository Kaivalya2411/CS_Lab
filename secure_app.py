"""
=============================================================================
OWASP VulnLab — SECURE REFERENCE IMPLEMENTATION  (port 5001)
=============================================================================
Structure:
  secure_app.py                  ← this file (app factory, blueprint registry)
  config/settings.py             ← SecureConfig
  database/db_secure.py          ← DB init + get_connection()
  modules/secure_app_modules/
    jwt_analyzer.py    hash_analyzer.py   encryption.py
    cloud_security.py  cve_lookup.py      incident_response.py
    threat_model.py    risk_calculator.py compliance.py
    code_review.py     pentest_report.py  recon.py
    secure_api.py
  templates/secure/              ← all page templates
  static/css/main.css            ← shared stylesheet
=============================================================================
"""
from flask import (Flask, render_template, request, session,
                   redirect, url_for, Blueprint, g)
import sqlite3, secrets, hashlib, hmac as _hmac, functools, html, os

# ── Config & DB ────────────────────────────────────────────────────────────
from config.settings    import SecureConfig
from database.db_secure import init as init_db, DB_PATH, hash_password

app = Flask(__name__)
app.config.from_object(SecureConfig)
app.config['SECURE_DB'] = DB_PATH

# ── Login attempt tracker (in-memory; use Redis in production) ─────────────
_login_attempts: dict = {}

# ── Auth helpers ───────────────────────────────────────────────────────────
def verify_password(plain: str, stored: str) -> bool:
    try:
        salt, iters, key = stored.split(':')
        test = hashlib.pbkdf2_hmac(
            'sha256', plain.encode(), salt.encode(), int(iters)
        ).hex()
        return _hmac.compare_digest(test, key)
    except Exception:
        return False

def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(16)
    return session['csrf_token']

def validate_csrf(token) -> bool:
    return _hmac.compare_digest(session.get('csrf_token', ''), token or '')

app.jinja_env.globals['csrf_token'] = generate_csrf_token

def login_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('core_secure.login'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('core_secure.login'))
        conn = sqlite3.connect(DB_PATH); conn.row_factory = sqlite3.Row
        u = conn.execute("SELECT role FROM users WHERE id=?",
                         (session['user_id'],)).fetchone()
        conn.close()
        if not u or u['role'] != 'admin':
            return render_template('secure/error.html', msg="Admin only"), 403
        return f(*args, **kwargs)
    return decorated

def csrf_required(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if request.method == 'POST':
            if not validate_csrf(request.form.get('csrf_token')):
                return render_template('secure/error.html',
                                       msg="CSRF validation failed"), 403
        return f(*args, **kwargs)
    return decorated

def is_rate_limited(ip: str) -> bool:
    import time
    a = _login_attempts.get(ip, {'count': 0, 'lockout': 0})
    if a['lockout'] > time.time():
        return True
    if a['count'] >= app.config.get('MAX_LOGIN_ATTEMPTS', 5):
        a['lockout'] = time.time() + app.config.get('LOCKOUT_SECONDS', 900)
        _login_attempts[ip] = a
        return True
    return False

def record_failed(ip: str):
    a = _login_attempts.get(ip, {'count': 0, 'lockout': 0})
    a['count'] += 1; _login_attempts[ip] = a

def reset_attempts(ip: str):
    _login_attempts.pop(ip, None)

def get_db():
    conn = sqlite3.connect(DB_PATH); conn.row_factory = sqlite3.Row; return conn

def log_audit(ip: str, action: str, detail: str = ''):
    try:
        conn = get_db()
        conn.execute("INSERT INTO audit_log(ip,action,detail) VALUES(?,?,?)",
                     (ip, action, detail))
        conn.commit(); conn.close()
    except Exception:
        pass

# ── Security headers ───────────────────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options']        = 'DENY'
    response.headers['X-Content-Type-Options']  = 'nosniff'
    response.headers['X-XSS-Protection']        = '1; mode=block'
    response.headers['Referrer-Policy']          = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy']       = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy']  = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline';"
    )
    return response

# ── Core blueprint ─────────────────────────────────────────────────────────
core_secure_bp = Blueprint('core_secure', __name__)

@core_secure_bp.route('/')
def index():
    return render_template('secure/index.html', user=session.get('user'))

@core_secure_bp.route('/login', methods=['GET', 'POST'])
@csrf_required
def login():
    error = None
    if request.method == 'POST':
        ip       = request.remote_addr
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        if is_rate_limited(ip):
            log_audit(ip, 'LOGIN_BLOCKED', username)
            return render_template('secure/login.html',
                                   error="Too many attempts. Try again in 15 minutes.")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        conn.close()
        if user and verify_password(password, user['password']):
            reset_attempts(ip)
            session.clear()
            session['user_id'] = user['id']
            session['user']    = {'id': user['id'], 'username': user['username'],
                                   'role': user['role']}
            log_audit(ip, 'LOGIN_SUCCESS', username)
            return redirect(url_for('core_secure.dashboard'))
        record_failed(ip)
        log_audit(ip, 'LOGIN_FAILED', username)
        error = "Invalid credentials"
    return render_template('secure/login.html', error=error)

@core_secure_bp.route('/search')
def search():
    q = request.args.get('q', '')
    results = []
    if q:
        conn = get_db()
        results = conn.execute(
            "SELECT id,title,content FROM notes WHERE content LIKE ? AND is_private=0",
            (f'%{q}%',)
        ).fetchall()
        conn.close()
    return render_template('secure/search.html', results=results, query=q)

@core_secure_bp.route('/comment', methods=['GET', 'POST'])
@csrf_required
def comment():
    _comments = getattr(app, '_secure_comments', [])
    if request.method == 'POST':
        author = html.escape(request.form.get('author', 'anonymous'))
        text   = html.escape(request.form.get('text', '')[:500])
        _comments.append({'author': author, 'text': text})
        app._secure_comments = _comments
    return render_template('secure/comment.html', comments=_comments)

@core_secure_bp.route('/dashboard')
@login_required
def dashboard():
    return render_template('secure/dashboard.html', user=session['user'])

@core_secure_bp.route('/admin')
@admin_required
def admin():
    conn  = get_db()
    users = conn.execute("SELECT id,username,email,role FROM users").fetchall()
    conn.close()
    return render_template('secure/admin.html', users=users)

@core_secure_bp.route('/note/<int:note_id>')
@login_required
def view_note(note_id):
    conn = get_db()
    note = conn.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    conn.close()
    if not note:
        return render_template('secure/error.html', msg="Note not found"), 404
    if note['is_private'] and note['user_id'] != session['user_id']:
        log_audit(request.remote_addr, 'IDOR_BLOCKED',
                  f"user {session['user_id']} tried note {note_id}")
        return render_template('secure/error.html', msg="Access denied"), 403
    return render_template('secure/note.html', note=note)

@core_secure_bp.route('/user/<int:user_id>')
@login_required
def view_user(user_id):
    if user_id != session['user_id'] and session['user'].get('role') != 'admin':
        return render_template('secure/error.html', msg="Access denied"), 403
    conn = get_db()
    user = conn.execute(
        "SELECT id,username,email,role FROM users WHERE id=?", (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        return render_template('secure/error.html', msg="User not found"), 404
    return render_template('secure/user_profile.html', profile=user)

@core_secure_bp.route('/security-headers')
def security_headers():
    return render_template('secure/security_headers.html')

@core_secure_bp.route('/compare')
def compare():
    return render_template('secure/compare.html')

@core_secure_bp.route('/password-checker', methods=['GET', 'POST'])
def password_checker():
    result = None
    if request.method == 'POST':
        pw = request.form.get('password', '')
        checks = [
            ('length',    len(pw) >= 12,                    'At least 12 characters'),
            ('upper',     any(c.isupper() for c in pw),     'Uppercase letter'),
            ('lower',     any(c.islower() for c in pw),     'Lowercase letter'),
            ('digit',     any(c.isdigit() for c in pw),     'Number'),
            ('special',   any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in pw), 'Special character'),
            ('no_common', pw.lower() not in ['password','123456','qwerty','admin','letmein'],
                          'Not a common password'),
            ('length16',  len(pw) >= 16,                    'Ideal: 16+ characters'),
        ]
        score  = sum(1 for _, passed, _ in checks if passed)
        result = {'checks': checks, 'score': score, 'total': len(checks), 'pw_len': len(pw)}
    return render_template('secure/password_checker.html', result=result)

@core_secure_bp.route('/audit-log')
@admin_required
def audit_log():
    conn = get_db()
    logs = conn.execute(
        "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 200"
    ).fetchall()
    conn.close()
    return render_template('secure/audit_log.html', logs=logs)

@core_secure_bp.route('/logout')
def logout():
    log_audit(request.remote_addr, 'LOGOUT',
              session.get('user', {}).get('username', ''))
    session.clear()
    return redirect(url_for('core_secure.login'))

app.register_blueprint(core_secure_bp)

# ── Security tool blueprints ───────────────────────────────────────────────
from modules.secure_app_modules.jwt_analyzer      import jwt_analyzer_bp
from modules.secure_app_modules.hash_analyzer     import hash_analyzer_bp
from modules.secure_app_modules.encryption        import encryption_bp
from modules.secure_app_modules.cloud_security    import cloud_security_bp
from modules.secure_app_modules.cve_lookup        import cve_lookup_bp
from modules.secure_app_modules.incident_response import incident_response_bp
from modules.secure_app_modules.threat_model      import threat_model_bp
from modules.secure_app_modules.risk_calculator   import risk_calculator_bp
from modules.secure_app_modules.compliance        import compliance_bp
from modules.secure_app_modules.code_review       import code_review_bp
from modules.secure_app_modules.pentest_report    import pentest_report_bp
from modules.secure_app_modules.recon             import recon_bp
from modules.secure_app_modules.secure_api        import secure_api_bp
from modules.secure_app_modules.role_checklists   import role_checklists_bp

for bp in [jwt_analyzer_bp, hash_analyzer_bp, encryption_bp, cloud_security_bp,
           cve_lookup_bp, incident_response_bp, threat_model_bp, risk_calculator_bp,
           compliance_bp, code_review_bp, pentest_report_bp, recon_bp, secure_api_bp,
           role_checklists_bp]:
    app.register_blueprint(bp)

# ── Global CSRF gate (excludes JSON API endpoints) ─────────────────────────
@app.before_request
def enforce_csrf():
    if (request.method == 'POST'
            and not request.path.startswith('/api/')):
        if not validate_csrf(request.form.get('csrf_token')):
            return render_template('secure/error.html',
                                   msg="CSRF validation failed"), 403

# ── Error handlers ─────────────────────────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):
    return render_template('secure/error.html', msg="Forbidden"), 403

@app.errorhandler(404)
def not_found(e):
    return render_template('secure/error.html', msg="Page not found"), 404

# ── Entry point ────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    print("\n" + "="*60)
    print("  OWASP VulnLab  —  SECURE APP")
    print(f"  http://127.0.0.1:{SecureConfig.PORT}")
    print("="*60 + "\n")
    app.run(host='127.0.0.1', port=SecureConfig.PORT, debug=False)
