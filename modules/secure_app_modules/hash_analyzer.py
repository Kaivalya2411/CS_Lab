"""
modules/secure_app_modules/hash_analyzer.py
SECURITY TOOL: Hash Algorithm Comparison
  Demonstrates why MD5/SHA1 are broken for password storage
  and why PBKDF2/bcrypt/Argon2 are required.
"""
import hashlib, secrets
from flask import Blueprint, request, render_template

hash_analyzer_bp = Blueprint('hash_analyzer', __name__)


@hash_analyzer_bp.route('/hash-analyzer', methods=['GET', 'POST'])
def hash_analyzer():
    result = None
    if request.method == 'POST':
        text = request.form.get('text', '')
        salt = secrets.token_hex(16)
        result = {
            'input':         text,
            'md5':           hashlib.md5(text.encode()).hexdigest(),
            'sha1':          hashlib.sha1(text.encode()).hexdigest(),
            'sha256':        hashlib.sha256(text.encode()).hexdigest(),
            'sha256_salted': hashlib.sha256((salt + text).encode()).hexdigest(),
            'pbkdf2':        hashlib.pbkdf2_hmac(
                                 'sha256', text.encode(), salt.encode(), 260000
                             ).hex(),
            'salt': salt,
        }
    return render_template('secure/hash_analyzer.html', result=result)
