"""
modules/vulnerable_app_modules/weak_crypto.py
VULNERABILITY: Sensitive Data Exposure / Weak Cryptography — A02:2021
  - Passwords stored in plain text (no hashing at all)
  - MD5 / SHA1 available — both cryptographically broken
  - No salting — rainbow tables instantly crack common passwords
EXPLOIT:
  1. Grab MD5 hash from /search UNION dump
  2. Paste into https://crackstation.net — cracked in < 1 second
"""
import hashlib
import sqlite3
from flask import Blueprint, request, render_template, current_app

weak_crypto_bp = Blueprint('weak_crypto', __name__)


@weak_crypto_bp.route('/crypto', methods=['GET', 'POST'])
def crypto_weak():
    result = None
    if request.method == 'POST':
        text = request.form.get('text', '')
        algo = request.form.get('algo', 'md5')
        # !! VULNERABLE !! — MD5 and SHA1 are broken for password storage
        if algo == 'md5':
            result = hashlib.md5(text.encode()).hexdigest()
        elif algo == 'sha1':
            result = hashlib.sha1(text.encode()).hexdigest()
        elif algo == 'sha256_no_salt':
            result = hashlib.sha256(text.encode()).hexdigest()
        elif algo == 'plain':
            result = text
    conn = sqlite3.connect(current_app.config['VULN_DB'])
    conn.row_factory = sqlite3.Row
    # !! VULNERABLE !! — passwords stored plain text in DB
    users = conn.execute("SELECT username, password FROM users").fetchall()
    conn.close()
    return render_template('vulnerable/crypto_weak.html', result=result, users=users)
