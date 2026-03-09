"""
modules/secure_app_modules/cloud_security.py
SECURITY TOOL: Cloud Security Checklist
  AWS / Azure / GCP / Universal controls for security audits.
"""
from flask import Blueprint, render_template

cloud_security_bp = Blueprint('cloud_security', __name__)

CHECKLIST = {
    'AWS': [
        ('S3 Bucket Public Access',    'Block all public access unless explicitly required',                              'CRITICAL'),
        ('IAM Root Account Usage',     'Root must have no access keys; use IAM roles',                                   'CRITICAL'),
        ('MFA on All Accounts',        'Enforce MFA for console and programmatic access',                                'HIGH'),
        ('Security Groups 0.0.0.0/0', 'Never allow inbound 0.0.0.0/0 on SSH/RDP/DB ports',                             'CRITICAL'),
        ('CloudTrail Logging',         'Enable CloudTrail in all regions with log file validation',                      'HIGH'),
        ('GuardDuty Enabled',          'Enable GuardDuty for threat detection across all accounts',                      'HIGH'),
        ('KMS Encryption at Rest',     'Encrypt EBS, RDS, S3 with KMS customer-managed keys',                           'HIGH'),
        ('VPC Flow Logs',              'Enable VPC Flow Logs for full network visibility',                               'MEDIUM'),
        ('IMDSv2 Only',                'Enforce IMDSv2 on EC2 to block SSRF-based metadata theft',                      'HIGH'),
        ('Secrets in Secrets Manager', 'Never hardcode secrets — use AWS Secrets Manager or SSM Parameter Store',        'CRITICAL'),
    ],
    'Azure': [
        ('Azure AD MFA',               'Enforce MFA via Conditional Access policies',                                    'CRITICAL'),
        ('RBAC Least Privilege',       'Avoid Owner/Contributor at subscription scope; use built-in roles',              'HIGH'),
        ('Storage Public Access',      'Disable public blob access on all storage accounts',                             'CRITICAL'),
        ('Defender for Cloud',         'Enable Microsoft Defender for Cloud on all subscriptions',                       'HIGH'),
        ('Azure Sentinel',             'Enable audit logs and route to Azure Sentinel SIEM',                             'HIGH'),
        ('NSG Rules Audit',            'Review Network Security Groups for overly permissive inbound rules',             'HIGH'),
        ('Disk Encryption',            'Enable Azure Disk Encryption on all VMs',                                        'HIGH'),
        ('Key Vault Access',           'Use managed identities; audit Key Vault access policies regularly',              'HIGH'),
    ],
    'GCP': [
        ('Org Policy Constraints',     'Apply org-level constraints — disable default network, enforce HTTPS',           'HIGH'),
        ('VPC Service Controls',       'Use VPC-SC to create security perimeters around sensitive APIs',                 'HIGH'),
        ('Binary Authorization',       'Enforce container image signing for GKE workloads',                              'HIGH'),
        ('Cloud Audit Logs',           'Enable Data Access audit logs for all services',                                 'HIGH'),
        ('Workload Identity',          'Use Workload Identity instead of service account keys for GKE',                  'CRITICAL'),
        ('Service Account Keys',       'Rotate/eliminate service account keys; prefer short-lived tokens',               'HIGH'),
    ],
    'Universal': [
        ('Zero Trust',                 'Never trust network location — verify every request explicitly',                  'CRITICAL'),
        ('CSPM Tool',                  'Use Cloud Security Posture Management (Prisma Cloud, Wiz, Orca)',                'HIGH'),
        ('Patch Management',           'Automated patching; max 72h SLA for critical CVEs',                             'CRITICAL'),
        ('Data Classification',        'Classify data before storing: public/internal/confidential/restricted',         'HIGH'),
        ('Incident Response Plan',     'Maintain and regularly test a cloud IR playbook',                                'HIGH'),
        ('Penetration Testing',        'Annual third-party pentest + bug bounty program',                                'HIGH'),
    ],
}


@cloud_security_bp.route('/cloud-security')
def cloud_security():
    return render_template('secure/cloud_security.html', checklist=CHECKLIST)
