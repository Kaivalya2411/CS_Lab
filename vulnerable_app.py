"""
=============================================================================
OWASP VulnLab — VULNERABLE APPLICATION  (port 5000)
=============================================================================
WARNING: INTENTIONALLY INSECURE. Lab use only.

Structure:
  vulnerable_app.py              ← this file (app factory, blueprint registry)
  config/settings.py             ← VulnerableConfig
  database/db_vulnerable.py      ← DB init + get_connection()
  modules/vulnerable_app_modules/
    sqli.py         xss.py          broken_auth.py
    idor.py         misconfig.py    jwt_attacks.py
    file_upload.py  ssrf.py         weak_crypto.py
    xxe.py          cmd_injection.py  api_vuln.py
  templates/vulnerable/          ← all page templates
  static/css/main.css            ← shared stylesheet
=============================================================================
"""
from flask import Flask, render_template, session, redirect, url_for, Blueprint

# ── Config & DB ────────────────────────────────────────────────────────────
from config.settings    import VulnerableConfig
from database.db_vulnerable import init as init_db, DB_PATH

app = Flask(__name__)
app.config.from_object(VulnerableConfig)
app.config['VULN_DB'] = DB_PATH       # consumed by all blueprint get_db() calls

# ── Core blueprint ─────────────────────────────────────────────────────────
core_bp = Blueprint('core', __name__)

@core_bp.route('/')
def index():
    return render_template('vulnerable/index.html', user=session.get('user'))

@core_bp.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('sqli.login'))
    return render_template('vulnerable/dashboard.html', user=session['user'])

app.register_blueprint(core_bp)

# ── Vulnerability blueprints ───────────────────────────────────────────────
from modules.vulnerable_app_modules.sqli          import sqli_bp
from modules.vulnerable_app_modules.xss           import xss_bp
from modules.vulnerable_app_modules.broken_auth   import broken_auth_bp
from modules.vulnerable_app_modules.idor          import idor_bp
from modules.vulnerable_app_modules.misconfig     import misconfig_bp
from modules.vulnerable_app_modules.jwt_attacks   import jwt_bp
from modules.vulnerable_app_modules.file_upload   import upload_bp
from modules.vulnerable_app_modules.ssrf          import ssrf_bp
from modules.vulnerable_app_modules.weak_crypto   import weak_crypto_bp
from modules.vulnerable_app_modules.xxe           import xxe_bp
from modules.vulnerable_app_modules.cmd_injection import cmd_injection_bp
from modules.vulnerable_app_modules.api_vuln      import api_vuln_bp

for bp in [sqli_bp, xss_bp, broken_auth_bp, idor_bp, misconfig_bp,
           jwt_bp, upload_bp, ssrf_bp, weak_crypto_bp, xxe_bp,
           cmd_injection_bp, api_vuln_bp]:
    app.register_blueprint(bp)

# ── Error handlers ─────────────────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return render_template('vulnerable/error.html', msg="Page not found"), 404

@app.errorhandler(500)
def server_error(e):
    # !! VULNERABLE — debug=True means Flask also shows full traceback
    return render_template('vulnerable/error.html', msg=str(e)), 500

# ── Entry point ────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    print("\n" + "="*60)
    print("  OWASP VulnLab  —  VULNERABLE APP")
    print(f"  http://127.0.0.1:{VulnerableConfig.PORT}")
    print("  FOR EDUCATIONAL USE ONLY — DO NOT EXPOSE PUBLICLY")
    print("="*60 + "\n")
    app.run(host='127.0.0.1', port=VulnerableConfig.PORT, debug=True)
