"""
modules/vulnerable_app_modules/sqli.py
VULNERABILITY: SQL Injection — A03:2021 Injection
  - Login bypass via string interpolation in WHERE clause
  - UNION-based data extraction via search endpoint
EXPLOIT:
  Login:  username = ' OR '1'='1' --   password = anything
  Search: ' UNION SELECT id,username,password FROM users--
"""
import sqlite3
from flask import Blueprint, request, session, redirect, url_for, render_template, g

sqli_bp = Blueprint('sqli', __name__)

def get_db():
    from flask import current_app
    db = sqlite3.connect(current_app.config['VULN_DB'])
    db.row_factory = sqlite3.Row
    return db


@sqli_bp.route('/login', methods=['GET', 'POST'])
def login():
    """
    VULNERABILITY: f-string SQL — user input interpolated directly.
    SELECT * FROM users WHERE username = '{username}' AND password = '{password}'
    """
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = get_db()
        # !! VULNERABLE !! — never do this
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            user = conn.execute(query).fetchone()
        except Exception as e:
            error = f"DB Error (leaked): {e}"
            conn.close()
            return render_template('vulnerable/login.html', error=error)
        conn.close()
        if user:
            session['user_id'] = user['id']
            session['user']    = dict(user)
            return redirect(url_for('core.dashboard'))
        else:
            error = "Invalid credentials"
    return render_template('vulnerable/login.html', error=error)


@sqli_bp.route('/search')
def search():
    """
    VULNERABILITY: UNION-based SQL injection via search parameter.
    GET /search?q=' UNION SELECT id,username,password FROM users--
    """
    q       = request.args.get('q', '')
    results = []
    error   = None
    if q:
        conn = get_db()
        # !! VULNERABLE !! — f-string in LIKE query
        query = f"SELECT id, title, content FROM notes WHERE content LIKE '%{q}%' AND is_private=0"
        try:
            results = conn.execute(query).fetchall()
        except Exception as e:
            error = str(e)   # !! VULNERABLE !! — leaks DB error to user
        conn.close()
    return render_template('vulnerable/search.html', results=results, query=q, error=error)
