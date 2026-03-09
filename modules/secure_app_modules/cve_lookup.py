"""
modules/secure_app_modules/cve_lookup.py
SECURITY TOOL: CVE / Vulnerability Database Search
  Searchable database of high-profile CVEs with CVSS scores and fixes.
"""
from flask import Blueprint, request, render_template

cve_lookup_bp = Blueprint('cve_lookup', __name__)

CVE_DB = [
    {'cve':'CVE-2021-44228','name':'Log4Shell',           'cvss':10.0,'component':'Apache Log4j 2.x',          'desc':'JNDI injection via log messages allows unauthenticated RCE.',                          'fix':'Upgrade to Log4j 2.17.1+'},
    {'cve':'CVE-2021-34527','name':'PrintNightmare',       'cvss':8.8, 'component':'Windows Print Spooler',     'desc':'Privilege escalation and RCE via Windows Print Spooler service.',                    'fix':'Disable Print Spooler or apply MS patch KB5004945'},
    {'cve':'CVE-2022-22965','name':'Spring4Shell',         'cvss':9.8, 'component':'Spring Framework',          'desc':'RCE via data binding on JDK9+ deployments.',                                        'fix':'Upgrade Spring Framework to 5.3.18+ or 5.2.20+'},
    {'cve':'CVE-2023-44487','name':'HTTP/2 Rapid Reset',   'cvss':7.5, 'component':'HTTP/2 Protocol',           'desc':'DDoS amplification via rapid stream reset cancellation.',                           'fix':'Patch web servers; rate-limit RST_STREAM frames'},
    {'cve':'CVE-2023-23397','name':'Outlook NTLM Leak',    'cvss':9.8, 'component':'Microsoft Outlook',         'desc':'Zero-click NTLM hash theft via calendar invite UNC path.',                         'fix':'Apply KB5023280; block outbound SMB at perimeter'},
    {'cve':'CVE-2024-3400', 'name':'PAN-OS Command Inject','cvss':10.0,'component':'Palo Alto PAN-OS',          'desc':'Unauthenticated command injection in GlobalProtect Gateway.',                       'fix':'Upgrade PAN-OS; apply hotfixes'},
    {'cve':'CVE-2021-26855','name':'ProxyLogon',           'cvss':9.8, 'component':'Microsoft Exchange',        'desc':'SSRF leading to unauthenticated RCE on Exchange servers.',                         'fix':'Apply KB5000871; check for webshells'},
    {'cve':'CVE-2020-1472', 'name':'Zerologon',            'cvss':10.0,'component':'Windows Netlogon',          'desc':'Privilege escalation to Domain Admin via Netlogon protocol flaw.',                 'fix':'Apply August 2020 patches; enforce secure channel'},
    {'cve':'CVE-2019-0708', 'name':'BlueKeep',             'cvss':9.8, 'component':'Windows RDP',               'desc':'Pre-auth RCE via RDP in Windows 7/2008 — wormable.',                               'fix':'Patch MS19-0708; disable RDP or enable NLA'},
    {'cve':'CVE-2017-0144', 'name':'EternalBlue',          'cvss':8.1, 'component':'Windows SMBv1',             'desc':'Used by WannaCry ransomware — SMB buffer overflow RCE.',                           'fix':'Disable SMBv1; apply MS17-010'},
]


@cve_lookup_bp.route('/cve-lookup', methods=['GET', 'POST'])
def cve_lookup():
    results = []; query = ''
    if request.method == 'POST':
        query   = request.form.get('query', '').lower()
        results = [c for c in CVE_DB if
                   query in c['cve'].lower()  or
                   query in c['name'].lower() or
                   query in c['component'].lower() or
                   query in c['desc'].lower()]
    return render_template('secure/cve_lookup.html',
                           results=results, query=query, all_cves=CVE_DB)
