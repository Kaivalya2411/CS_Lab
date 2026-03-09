"""
modules/secure_app_modules/jwt_analyzer.py
SECURITY TOOL: JWT Decoder & Security Analyzer
  - Decodes any JWT without verifying signature
  - Flags: alg:none, missing exp, weak algorithms, privilege claims
  - Shows secure implementation patterns
"""
import json, base64, time
from flask import Blueprint, request, render_template

jwt_analyzer_bp = Blueprint('jwt_analyzer', __name__)


def _b64url_decode(s):
    s += '=' * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


@jwt_analyzer_bp.route('/jwt-analyzer', methods=['GET', 'POST'])
def jwt_analyzer():
    result = None
    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        try:
            parts = token.split('.')
            if len(parts) != 3:
                result = {'error': 'Not a valid JWT — needs 3 dot-separated parts'}
            else:
                header  = json.loads(_b64url_decode(parts[0]))
                payload = json.loads(_b64url_decode(parts[1]))
                issues  = []

                if header.get('alg', '').lower() == 'none':
                    issues.append({'sev': 'CRITICAL',
                                   'msg': 'alg:none — no signature! Token can be freely forged.'})
                if header.get('alg', '') in ['HS256', 'HS384', 'HS512']:
                    issues.append({'sev': 'WARN',
                                   'msg': 'Symmetric HMAC — secret must be ≥256 random bits. Weak secrets crackable with hashcat -m 16500.'})
                if 'exp' not in payload:
                    issues.append({'sev': 'HIGH',
                                   'msg': 'No expiry (exp) claim — token is valid forever.'})
                elif payload['exp'] < time.time():
                    issues.append({'sev': 'INFO', 'msg': 'Token is EXPIRED.'})
                if 'iat' not in payload:
                    issues.append({'sev': 'LOW',
                                   'msg': 'No issued-at (iat) claim — replay attacks harder to detect.'})
                if payload.get('role') == 'admin' or payload.get('is_admin'):
                    issues.append({'sev': 'WARN',
                                   'msg': 'Privilege claim in token — server must re-validate role from DB on every request.'})

                result = {
                    'header':  header,
                    'payload': payload,
                    'issues':  issues,
                    'raw_sig': parts[2][:20] + '...',
                }
        except Exception as e:
            result = {'error': str(e)}
    return render_template('secure/jwt_analyzer.html', result=result)
