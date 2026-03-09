"""
modules/secure_app_modules/encryption.py
SECURITY TOOL: Encryption Playground
  Compares weak encodings (XOR, ROT13, Base64) against real encryption (AES-256-CBC).
  Teaches what "real encryption" actually means.
"""
import base64, hashlib, secrets
from flask import Blueprint, request, render_template

encryption_bp = Blueprint('encryption', __name__)


def xor_cipher(text, key):
    return ''.join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(text))


@encryption_bp.route('/encryption', methods=['GET', 'POST'])
def encryption_playground():
    result = None
    if request.method == 'POST':
        text   = request.form.get('text', '')
        method = request.form.get('method', 'xor')
        key    = request.form.get('key', 'key') or 'key'

        if method == 'xor':
            enc    = xor_cipher(text, key)
            result = {'method': 'XOR Cipher', 'encrypted': enc.encode().hex(),
                      'weakness': 'Trivially broken by frequency analysis. Key reuse is catastrophic.',
                      'safe': False}
        elif method == 'rot13':
            import codecs
            result = {'method': 'ROT13', 'encrypted': codecs.encode(text, 'rot_13'),
                      'weakness': 'ROT13 is a substitution cipher — not encryption. Zero security.',
                      'safe': False}
        elif method == 'b64':
            result = {'method': 'Base64', 'encrypted': base64.b64encode(text.encode()).decode(),
                      'weakness': 'Base64 is ENCODING not encryption. Anyone can decode it instantly.',
                      'safe': False}
        elif method == 'aes':
            try:
                from Crypto.Cipher import AES
                from Crypto.Util.Padding import pad
                key_bytes = hashlib.sha256(key.encode()).digest()
                iv        = secrets.token_bytes(16)
                cipher    = AES.new(key_bytes, AES.MODE_CBC, iv)
                ct        = cipher.encrypt(pad(text.encode(), 16))
                result    = {
                    'method': 'AES-256-CBC',
                    'encrypted': base64.b64encode(iv + ct).decode(),
                    'weakness': 'AES-256-CBC is strong when used correctly (random IV, authenticated with GCM in production).',
                    'safe': True
                }
            except ImportError:
                key_bytes = hashlib.sha256(key.encode()).digest()[:16]
                result    = {
                    'method': 'AES (install pycryptodome for full demo)',
                    'encrypted': f'Derived key (SHA-256): {key_bytes.hex()}',
                    'weakness': 'pip install pycryptodome to enable full AES-256-CBC demo.',
                    'safe': True
                }
    return render_template('secure/encryption.html', result=result)
