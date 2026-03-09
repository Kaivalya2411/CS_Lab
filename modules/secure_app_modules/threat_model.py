"""
modules/secure_app_modules/threat_model.py
SECURITY TOOL: STRIDE Threat Modeling
"""
from flask import Blueprint, request, render_template

threat_model_bp = Blueprint('threat_model', __name__)

STRIDE_DATA = {
    'Spoofing':             {'color':'#ff6b9d','icon':'🎭','desc':'Attacker impersonates a user or system component.','controls':['Strong authentication (MFA, certificates)','HMAC request signing','JWT with proper validation','Mutual TLS (mTLS)']},
    'Tampering':            {'color':'#ff9f43','icon':'✏️','desc':'Unauthorised modification of data in transit or at rest.','controls':['HMAC/digital signatures on data','TLS in transit','DB integrity constraints','Write-once audit logs','File integrity monitoring (FIM)']},
    'Repudiation':          {'color':'#ffd32a','icon':'🙈','desc':'User denies performing an action — no proof exists.','controls':['Tamper-evident audit logs','Cryptographic non-repudiation','Centralised SIEM log shipping','Legal hold policies']},
    'Info Disclosure':      {'color':'#0fbcf9','icon':'📤','desc':'Sensitive data exposed to unauthorised parties.','controls':['Encryption at rest (AES-256) and in transit (TLS 1.3)','Principle of least privilege','Data masking / tokenisation','Secrets manager','DLP tooling']},
    'Denial of Service':    {'color':'#ff5e57','icon':'🔥','desc':'Resource made unavailable to legitimate users.','controls':['Rate limiting / throttling','CDN / WAF (Cloudflare, AWS WAF)','Auto-scaling and circuit breakers','Input size limits','CAPTCHA on sensitive endpoints']},
    'Elevation of Privilege':{'color':'#c56cf0','icon':'⬆️','desc':'Attacker gains higher permissions than authorised.','controls':['Role validation from DB (not cookie)','Principle of least privilege','PAM / just-in-time access','Input validation','Regular access reviews']},
}


@threat_model_bp.route('/threat-model', methods=['GET', 'POST'])
def threat_model():
    findings = []
    component = ''
    if request.method == 'POST':
        component = request.form.get('component', '')
        selected  = request.form.getlist('threats')
        notes     = request.form.get('notes', '')
        for t in selected:
            if t in STRIDE_DATA:
                findings.append({'threat': t, 'component': component,
                                  'notes': notes, 'data': STRIDE_DATA[t]})
    return render_template('secure/threat_model.html',
                           stride=STRIDE_DATA, findings=findings, component=component)
