"""
modules/vulnerable_app_modules/ssrf.py
VULNERABILITY: Server-Side Request Forgery (SSRF) — A10:2021
  - Server fetches any URL supplied by user with no validation
EXPLOIT:
  http://169.254.169.254/latest/meta-data/iam/security-credentials/  (AWS)
  http://localhost:5000/config    (internal endpoint)
  file:///etc/passwd              (local file read)
"""
import urllib.request as _urllib
from flask import Blueprint, request, render_template

ssrf_bp = Blueprint('ssrf', __name__)


@ssrf_bp.route('/ssrf', methods=['GET', 'POST'])
def ssrf():
    result = None; error = None; url = ''
    if request.method == 'POST':
        url = request.form.get('url', '')
        try:
            # !! VULNERABLE !! — no URL validation, no allowlist
            req = _urllib.Request(url, headers={'User-Agent': 'VulnLab/1.0'})
            with _urllib.urlopen(req, timeout=3) as resp:
                result = resp.read(4096).decode('utf-8', errors='replace')
        except Exception as e:
            error = str(e)
    return render_template('vulnerable/ssrf.html', result=result, error=error, url=url)
