"""
modules/vulnerable_app_modules/broken_auth.py
VULNERABILITY: Broken Authentication — A07:2021
  - Hardcoded weak secret key (secret123)
  - Passwords stored in plain text
  - No rate limiting or account lockout
  - Full user dict (including plain-text password) stored in session cookie
EXPLOIT:
  flask-unsign --sign \
    --cookie "{'user_id':1,'user':{'role':'admin','username':'admin'}}" \
    --secret secret123
"""
from flask import Blueprint, session, redirect, url_for, render_template, request

broken_auth_bp = Blueprint('broken_auth', __name__)


@broken_auth_bp.route('/dashboard')
def dashboard():
    """
    VULNERABILITY: Entire user dict (incl. plain-text password) stored in
    session cookie, signed with hardcoded secret key 'secret123'.
    Attacker can forge any session with flask-unsign.
    """
    if 'user' not in session:
        return redirect(url_for('sqli.login'))
    return render_template('vulnerable/dashboard.html', user=session['user'])


@broken_auth_bp.route('/admin')
def admin():
    """
    VULNERABILITY: Role checked from session cookie — never re-validated from DB.
    Forge cookie with role='admin' to gain access.
    """
    if 'user' not in session:
        return redirect(url_for('sqli.login'))
    if session['user'].get('role') != 'admin':
        return render_template('vulnerable/error.html', msg="Access Denied - Admins only"), 403
    import sqlite3
    from flask import current_app
    conn = sqlite3.connect(current_app.config['VULN_DB'])
    conn.row_factory = sqlite3.Row
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return render_template('vulnerable/admin.html', users=users)


@broken_auth_bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('sqli.login'))
