"""
modules/secure_app_modules/recon.py
SECURITY TOOL: Reconnaissance Simulator
  DNS lookup, common port scan, HTTP security header analysis.
  Restricted to safe targets only — for demonstration purposes.
"""
import socket
from flask import Blueprint, request, render_template, session, redirect, url_for

recon_bp = Blueprint('recon', __name__)

SAFE_TARGETS = ['localhost', '127.0.0.1', 'scanme.nmap.org']
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                3306, 3389, 5432, 6379, 8080, 8443]


def _login_required(f):
    import functools
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('core_secure.login'))
        return f(*args, **kwargs)
    return decorated


@recon_bp.route('/recon', methods=['GET', 'POST'])
@_login_required
def recon():
    results = {}
    if request.method == 'POST':
        target    = request.form.get('target', '').strip()
        scan_type = request.form.get('scan_type', 'dns')

        if target not in SAFE_TARGETS:
            results = {'error': f'For safety, only scan: {", ".join(SAFE_TARGETS)}'}

        elif scan_type == 'dns':
            try:
                ip = socket.gethostbyname(target)
                results = {'type': 'DNS Lookup', 'target': target, 'ip': ip}
            except Exception as e:
                results = {'error': str(e)}

        elif scan_type == 'ports':
            open_ports = []
            for port in COMMON_PORTS:
                try:
                    s = socket.socket()
                    s.settimeout(0.3)
                    if s.connect_ex((target, port)) == 0:
                        try:    service = socket.getservbyport(port)
                        except: service = 'unknown'
                        open_ports.append({'port': port, 'service': service})
                    s.close()
                except: pass
            results = {'type': 'Port Scan', 'target': target, 'open_ports': open_ports}

        elif scan_type == 'headers':
            try:
                import urllib.request
                req = urllib.request.Request(f'http://{target}', method='HEAD')
                with urllib.request.urlopen(req, timeout=3) as r:
                    headers = dict(r.headers)
                sec_headers = ['x-frame-options', 'content-security-policy',
                               'x-content-type-options', 'strict-transport-security',
                               'x-xss-protection', 'referrer-policy']
                analysis = {h: headers.get(h, '⚠ MISSING') for h in sec_headers}
                results = {'type': 'Header Analysis', 'target': target, 'headers': analysis}
            except Exception as e:
                results = {'error': str(e)}

    return render_template('secure/recon.html', results=results)
