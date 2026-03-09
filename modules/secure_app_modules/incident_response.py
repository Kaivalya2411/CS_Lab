"""
modules/secure_app_modules/incident_response.py
SECURITY TOOL: Incident Response Playbooks
  NIST IR lifecycle: Contain → Identify → Eradicate → Recover → Lessons Learned
  Covers: SQLi, Credential Compromise, S3 Exposure, Ransomware
"""
from flask import Blueprint, render_template

incident_response_bp = Blueprint('incident_response', __name__)

PLAYBOOKS = [
    {
        'name': 'SQL Injection Attack', 'severity': 'CRITICAL',
        'indicators': [
            'Unusual DB error messages in logs',
            'Unexpected data in API responses',
            'WAF alerts on SQLi patterns',
            'Anomalous database query volume',
        ],
        'steps': [
            ('CONTAIN',   'Block offending IP(s) at WAF/firewall immediately'),
            ('CONTAIN',   'Put application in maintenance mode if active exploitation confirmed'),
            ('IDENTIFY',  'Review web server and DB logs for injected queries'),
            ('IDENTIFY',  'Identify all affected endpoints and data accessed/exfiltrated'),
            ('ERADICATE', 'Patch vulnerable code with parameterized queries'),
            ('ERADICATE', 'Reset all database credentials'),
            ('RECOVER',   'Restore from last known-good backup if data was tampered'),
            ('LESSONS',   'Implement WAF rules, DAST scanning in CI/CD pipeline'),
        ]
    },
    {
        'name': 'Compromised Credentials / Account Takeover', 'severity': 'HIGH',
        'indicators': [
            'Login from unusual geography or impossible travel',
            'Multiple failed logins followed by success',
            'UEBA alert on abnormal user behaviour',
            'Credential found in breach database',
        ],
        'steps': [
            ('CONTAIN',   'Immediately invalidate all active sessions for compromised account'),
            ('CONTAIN',   'Force password reset and MFA re-enrollment'),
            ('IDENTIFY',  'Review all actions taken under the compromised account'),
            ('IDENTIFY',  'Check for lateral movement, privilege escalation, data exfiltration'),
            ('ERADICATE', 'Remove any persistence: API keys, OAuth tokens, SSH keys, backdoors'),
            ('RECOVER',   'Review and revert any unauthorised changes'),
            ('NOTIFY',    'Notify affected users; GDPR 72h notification if PII breached'),
            ('LESSONS',   'Implement UEBA, enforce MFA, review access log retention'),
        ]
    },
    {
        'name': 'Cloud S3 Bucket Data Exposure', 'severity': 'CRITICAL',
        'indicators': [
            'AWS Config / Macie alert: public bucket',
            'Unexpected external traffic to S3',
            'Data appearing on paste sites or dark web',
            'CloudTrail: PutBucketAcl with public-read',
        ],
        'steps': [
            ('CONTAIN',   'Set bucket to Block All Public Access immediately'),
            ('CONTAIN',   'Revoke any public bucket policies and ACLs'),
            ('IDENTIFY',  'Use S3 Server Access Logs / CloudTrail to identify what was accessed'),
            ('IDENTIFY',  'Classify exposed data — PII, credentials, intellectual property?'),
            ('ERADICATE', 'Rotate any credentials or secrets found in the bucket'),
            ('RECOVER',   'Audit all S3 buckets org-wide for similar misconfigurations'),
            ('NOTIFY',    'If PII exposed: notify DPA within 72h (GDPR); notify individuals'),
            ('LESSONS',   'Enable AWS Config rule s3-bucket-public-read-prohibited org-wide'),
        ]
    },
    {
        'name': 'Ransomware / Malware Infection', 'severity': 'CRITICAL',
        'indicators': [
            'Files encrypted with unknown extension',
            'Ransom note dropped on filesystem',
            'AV / EDR alert on malicious process',
            'Unusual outbound network connections (C2)',
        ],
        'steps': [
            ('CONTAIN',   'Isolate infected systems from network immediately — unplug if needed'),
            ('CONTAIN',   'Disable affected accounts; revoke VPN and privileged access'),
            ('IDENTIFY',  'Identify patient zero — initial vector: phishing, RDP, supply chain'),
            ('IDENTIFY',  'Determine blast radius — which systems and data are affected'),
            ('ERADICATE', 'Rebuild infected systems from scratch — never attempt to clean'),
            ('RECOVER',   'Restore from offline/immutable backups — verify integrity first'),
            ('NOTIFY',    'Notify CISO, legal, law enforcement; initiate cyber insurance claim'),
            ('LESSONS',   'Deploy EDR, email filtering, privileged access workstations, offline backups'),
        ]
    },
]


@incident_response_bp.route('/incident-response')
def incident_response():
    return render_template('secure/incident_response.html', playbooks=PLAYBOOKS)
