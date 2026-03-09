"""
modules/vulnerable_app_modules/idor.py
VULNERABILITY: Insecure Direct Object Reference (IDOR) — A01:2021
  - /note/<id>  — no ownership check, any user reads any note
  - /user/<id>  — exposes SSN, credit card, plain-text password to any caller
EXPLOIT:
  GET /note/1   → reads admin's private secret note
  GET /user/1   → dumps admin's SSN and credit card number
"""
import sqlite3
from flask import Blueprint, render_template, current_app

idor_bp = Blueprint('idor', __name__)


def get_db():
    conn = sqlite3.connect(current_app.config['VULN_DB'])
    conn.row_factory = sqlite3.Row
    return conn


@idor_bp.route('/note/<int:note_id>')
def view_note(note_id):
    """
    VULNERABILITY: No session check, no ownership validation.
    Any visitor — authenticated or not — can read any note by ID.
    """
    conn = get_db()
    # !! VULNERABLE !! — no WHERE user_id = session['user_id']
    note = conn.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    conn.close()
    if not note:
        return render_template('vulnerable/error.html', msg="Note not found"), 404
    return render_template('vulnerable/note.html', note=note)


@idor_bp.route('/user/<int:user_id>')
def view_user(user_id):
    """
    VULNERABILITY: Returns full user record — password, SSN, credit card —
    with no authentication and no ownership check.
    """
    conn = get_db()
    # !! VULNERABLE !! — SELECT * returns all columns including PII
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if not user:
        return render_template('vulnerable/error.html', msg="User not found"), 404
    return render_template('vulnerable/user_profile.html', profile=user)
