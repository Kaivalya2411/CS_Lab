"""
modules/secure_app_modules/compliance.py
SECURITY TOOL: Compliance Mapper
  Maps OWASP vulnerability findings to NIST SP 800-53, ISO 27001:2022,
  SOC 2, PCI-DSS v4, and OWASP ASVS control IDs.
"""
from flask import Blueprint, request, render_template

compliance_bp = Blueprint('compliance', __name__)

COMPLIANCE_MAP = {
    'SQL Injection':               {'NIST SP 800-53':['SI-10','SA-11'],                         'ISO 27001:2022':['A.8.28','A.8.29'],           'SOC 2':['CC6.1','CC7.1'],        'PCI-DSS v4':['Req 6.2.4','Req 6.3.2'],    'OWASP ASVS':['V5.3.4','V5.3.5']},
    'XSS':                         {'NIST SP 800-53':['SI-10','SI-15'],                         'ISO 27001:2022':['A.8.28','A.8.29'],           'SOC 2':['CC6.1','CC7.2'],        'PCI-DSS v4':['Req 6.2.4','Req 6.4.2'],   'OWASP ASVS':['V5.3.3','V14.4.3']},
    'Broken Authentication':       {'NIST SP 800-53':['IA-2','IA-5','AC-7'],                    'ISO 27001:2022':['A.5.17','A.8.5'],            'SOC 2':['CC6.1','CC6.2'],        'PCI-DSS v4':['Req 8.2','Req 8.3'],       'OWASP ASVS':['V2.1','V2.2']},
    'IDOR / Broken Access Control':{'NIST SP 800-53':['AC-3','AC-6'],                           'ISO 27001:2022':['A.5.15','A.8.3'],            'SOC 2':['CC6.1','CC6.3'],        'PCI-DSS v4':['Req 7.2','Req 7.3'],       'OWASP ASVS':['V4.1','V4.2']},
    'Security Misconfiguration':   {'NIST SP 800-53':['CM-6','CM-7'],                           'ISO 27001:2022':['A.8.8','A.8.9'],             'SOC 2':['CC7.1','CC8.1'],        'PCI-DSS v4':['Req 2.2','Req 6.3.3'],     'OWASP ASVS':['V14.1','V14.2']},
    'Sensitive Data Exposure':     {'NIST SP 800-53':['SC-28','SC-8'],                          'ISO 27001:2022':['A.8.24','A.5.33'],           'SOC 2':['CC6.7','CC9.2'],        'PCI-DSS v4':['Req 3.5','Req 4.2'],       'OWASP ASVS':['V6.2','V6.3','V9.1']},
    'SSRF':                        {'NIST SP 800-53':['SC-7','SI-10'],                          'ISO 27001:2022':['A.8.20','A.8.22'],           'SOC 2':['CC6.6','CC6.1'],        'PCI-DSS v4':['Req 1.3','Req 6.2.4'],     'OWASP ASVS':['V10.3','V1.12']},
    'JWT Vulnerabilities':         {'NIST SP 800-53':['IA-2','SC-8','SC-28'],                   'ISO 27001:2022':['A.8.24','A.8.5'],            'SOC 2':['CC6.1','CC6.2'],        'PCI-DSS v4':['Req 8.3','Req 6.2.4'],     'OWASP ASVS':['V3.5','V2.10']},
}


@compliance_bp.route('/compliance', methods=['GET', 'POST'])
def compliance():
    results = {}; selected = []
    if request.method == 'POST':
        selected = request.form.getlist('vulns')
        for v in selected:
            if v in COMPLIANCE_MAP:
                results[v] = COMPLIANCE_MAP[v]
    return render_template('secure/compliance.html',
                           compliance_map=COMPLIANCE_MAP, results=results, selected=selected)
