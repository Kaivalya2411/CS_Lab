"""
modules/secure_app_modules/role_checklists.py
─────────────────────────────────────────────────────────────────────────────
SECURITY TOOL: Role-Based Security Checklists
  8 roles × 20-25 checks each covering:
    Security Roles:
      - SOC Analyst
      - Penetration Tester
      - Application Security Engineer
    Compliance / Management:
      - CISO (Chief Information Security Officer)
      - Risk Analyst
      - Security Auditor
    Specialist:
      - Information Security Auditor
      - Cloud Security Engineer
─────────────────────────────────────────────────────────────────────────────
"""
from flask import Blueprint, request, render_template

role_checklists_bp = Blueprint('role_checklists', __name__)

# ── Role metadata ──────────────────────────────────────────────────────────
ROLE_META = {
    'SOC Analyst': {
        'icon':  '🖥',
        'color': 'var(--blue)',
        'badge': 'DEFENSIVE',
        'desc':  'Day-to-day monitoring, triage, and incident detection responsibilities for a Security Operations Center analyst.',
        'certs': ['CompTIA Security+', 'CompTIA CySA+', 'Splunk Core Certified User', 'Microsoft SC-200', 'EC-Council CEH'],
    },
    'Penetration Tester': {
        'icon':  '🎯',
        'color': 'var(--red)',
        'badge': 'OFFENSIVE',
        'desc':  'Ethical hacking, vulnerability assessment, and exploitation techniques for authorised security testing engagements.',
        'certs': ['OSCP (OffSec)', 'CEH', 'GPEN', 'eJPT', 'CompTIA PenTest+'],
    },
    'AppSec Engineer': {
        'icon':  '🔧',
        'color': 'var(--green)',
        'badge': 'ENGINEERING',
        'desc':  'Embedding security into the software development lifecycle — SAST, DAST, threat modelling, and secure design reviews.',
        'certs': ['CSSLP (ISC²)', 'GWEB (GIAC)', 'CASE (EC-Council)', 'CompTIA Security+'],
    },
    'CISO': {
        'icon':  '🏛',
        'color': 'var(--amber)',
        'badge': 'LEADERSHIP',
        'desc':  'Strategic security leadership, programme governance, board reporting, budget ownership, and regulatory accountability.',
        'certs': ['CISSP (ISC²)', 'CISM (ISACA)', 'CRISC (ISACA)', 'CCISO (EC-Council)'],
    },
    'Risk Analyst': {
        'icon':  '📊',
        'color': '#ff9f43',
        'badge': 'GRC',
        'desc':  'Identifying, quantifying, and treating information security risks using structured frameworks and risk registers.',
        'certs': ['CRISC (ISACA)', 'CISA (ISACA)', 'ISO 31000 Lead Risk Manager', 'CompTIA Security+'],
    },
    'Security Auditor': {
        'icon':  '📋',
        'color': '#a29bfe',
        'badge': 'AUDIT',
        'desc':  'Internal and external security audit execution covering controls testing, evidence collection, and findings reporting.',
        'certs': ['CISA (ISACA)', 'ISO 27001 Lead Auditor', 'CISSP', 'CompTIA Security+'],
    },
    'Information Security Auditor': {
        'icon':  '🔍',
        'color': '#fd79a8',
        'badge': 'IS AUDIT',
        'desc':  'Specialist IT/IS audit role covering system-level controls, access management, data integrity, and compliance testing.',
        'certs': ['CISA (ISACA)', 'CRISC', 'ISO 27001 LA', 'CGEIT', 'CIA (IIA)'],
    },
    'Cloud Security Engineer': {
        'icon':  '☁',
        'color': '#74b9ff',
        'badge': 'CLOUD',
        'desc':  'Designing, implementing, and monitoring security controls across AWS, Azure, and GCP cloud environments.',
        'certs': ['AWS Security Specialty', 'CCSP (ISC²)', 'Google PCSE', 'AZ-500', 'CompTIA Cloud+'],
    },
}

# ── Checklists ─────────────────────────────────────────────────────────────
ROLE_CHECKLISTS = {

    # ══════════════════════════════════════════════════════════════════════
    'SOC Analyst': [
        ('SIEM Alert Triage',           'Review and prioritise alerts by severity; correlate with threat intel before escalating',                                    'DAILY',    'CRITICAL'),
        ('Log Source Health Check',     'Verify all log sources (firewall, EDR, DNS, AD) are ingesting and timestamps are current',                                   'DAILY',    'HIGH'),
        ('IOC Lookups',                 'Search SIEM for known bad IPs/domains/hashes from threat intel feeds (MISP, VirusTotal, OTX)',                              'DAILY',    'HIGH'),
        ('Phishing Email Analysis',     'Examine headers (SPF/DKIM/DMARC), links, and attachments in sandboxes (Any.run, Hybrid Analysis)',                          'DAILY',    'HIGH'),
        ('Endpoint Alert Review',       'Triage EDR detections (CrowdStrike/Defender); check process tree, parent-child relationships, and lateral movement signs',  'DAILY',    'CRITICAL'),
        ('Failed Login Monitoring',     'Alert on >5 failed logins per account per hour; check for password spraying patterns across multiple accounts',              'DAILY',    'HIGH'),
        ('Privilege Escalation Checks', 'Monitor for new admin account creation, group membership changes, and sudo/UAC bypass events',                              'DAILY',    'CRITICAL'),
        ('Network Anomaly Detection',   'Review NetFlow/DNS logs for beaconing patterns, large data transfers, and connections to new external IPs',                 'DAILY',    'HIGH'),
        ('Incident Ticket Management',  'Update all open incident tickets with findings, timelines, and escalation status within SLA',                               'DAILY',    'MEDIUM'),
        ('Threat Intelligence Review',  'Read daily threat intel briefs; update IOC blocklists; check CISA KEV catalog for new exploited vulnerabilities',           'DAILY',    'HIGH'),
        ('Lateral Movement Detection',  'Hunt for PsExec, WMI, RDP, pass-the-hash, and Kerberoasting indicators in event logs (4624, 4625, 4648, 4768)',            'WEEKLY',   'CRITICAL'),
        ('Data Exfiltration Monitoring','Alert on abnormal upload volumes to cloud storage (S3, OneDrive) or uncommon external destinations via DLP/proxy',          'DAILY',    'CRITICAL'),
        ('Vulnerability Scanner Review','Review new CRITICAL/HIGH findings from Nessus/Qualys; confirm patch status with asset owners',                              'WEEKLY',   'HIGH'),
        ('Playbook Execution',          'Follow documented IR playbooks for each alert type; document every action taken and decision made',                         'PER CASE', 'HIGH'),
        ('Containment Actions',         'Isolate compromised endpoints via EDR; block malicious IPs at firewall; disable compromised accounts in AD',                'PER CASE', 'CRITICAL'),
        ('Evidence Collection',         'Capture forensic artefacts: memory dumps, disk images, packet captures, log exports before containment changes',           'PER CASE', 'HIGH'),
        ('Escalation Procedures',       'Know when to escalate to Tier 2/3: confirmed compromise, ransomware, PII breach, C2 communication detected',               'PER CASE', 'CRITICAL'),
        ('False Positive Tuning',       'Document false positives; work with SIEM engineer to update detection rules and reduce noise by 10% per quarter',          'WEEKLY',   'MEDIUM'),
        ('Shift Handover Report',       'Document open incidents, active investigations, and pending actions clearly in handover notes',                             'DAILY',    'HIGH'),
        ('MITRE ATT&CK Mapping',        'Map all confirmed incidents to ATT&CK tactics and techniques; update detection coverage gaps',                              'WEEKLY',   'HIGH'),
        ('Dark Web Monitoring',         'Check for leaked credentials, internal data, or brand mentions on dark web feeds (SpyCloud, Flare)',                        'WEEKLY',   'HIGH'),
        ('Cloud Audit Log Review',      'Review CloudTrail/Azure Activity Log for: root logins, new IAM roles, unapproved regions, S3 ACL changes',                 'DAILY',    'HIGH'),
        ('Reporting Metrics',           'Track and report: MTTD, MTTR, alert volume, false positive rate, incidents by category per reporting period',              'MONTHLY',  'MEDIUM'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'Penetration Tester': [
        ('Scope & Rules of Engagement', 'Obtain written RoE signed by authorised client contact; define in-scope IPs, domains, test windows, and prohibited actions', 'PRE-TEST',  'CRITICAL'),
        ('Threat Modelling',            'Map attack surface: enumerate entry points, identify high-value targets, prioritise based on business impact',               'PRE-TEST',  'HIGH'),
        ('OSINT Reconnaissance',        'Passive recon: Shodan, WHOIS, LinkedIn, GitHub leaks, Google dorks, certificate transparency (crt.sh), Wayback Machine',    'RECON',     'HIGH'),
        ('Network Scanning',            'Nmap: service version detection (-sV), OS fingerprinting (-O), script scan (-sC); validate findings before exploitation',    'RECON',     'HIGH'),
        ('Vulnerability Scanning',      'Run Nessus/OpenVAS; correlate findings with CVSS scores; distinguish exploitable from theoretical',                         'SCANNING',  'HIGH'),
        ('Web App Testing (OWASP)',     'Test all OWASP Top 10: SQLi, XSS, IDOR, SSRF, XXE, broken auth, misconfig, insecure deserialisation, SSTI',                'EXPLOITATION','CRITICAL'),
        ('Authentication Testing',      'Test: default creds, brute force, account lockout bypass, MFA bypass, password reset flaws, session fixation',              'EXPLOITATION','CRITICAL'),
        ('Privilege Escalation (Linux)','Check: sudo -l, SUID/SGID binaries, cron jobs, world-writable files, kernel exploits, PATH hijacking, capabilities',       'POST-EXPLOIT','CRITICAL'),
        ('Privilege Escalation (Windows)','Check: AlwaysInstallElevated, unquoted service paths, weak ACLs, DLL hijacking, token impersonation, SeImpersonatePrivilege', 'POST-EXPLOIT','CRITICAL'),
        ('Active Directory Attacks',    'Test: Kerberoasting, AS-REP roasting, DCSync, pass-the-hash, BloodHound path analysis, GPO misconfigurations',              'POST-EXPLOIT','CRITICAL'),
        ('Lateral Movement Testing',    'Attempt WMI, PsExec, RDP, SMB relay, credential re-use across identified hosts within scope',                              'POST-EXPLOIT','HIGH'),
        ('Password Cracking',           'Use Hashcat/John with rockyou + custom rules; document cracked hashes and time-to-crack for report',                        'POST-EXPLOIT','HIGH'),
        ('API Security Testing',        'Test: BOLA, BFLA, mass assignment, lack of rate limiting, JWT attacks, sensitive data in responses',                        'EXPLOITATION','HIGH'),
        ('Network Segmentation Testing','Verify VLAN hopping, inter-VLAN routing, firewall rule bypass; test DMZ-to-internal access controls',                       'EXPLOITATION','HIGH'),
        ('Social Engineering (if scoped)','Phishing simulation, vishing, physical access attempts — only if explicitly in scope and signed off',                     'OPTIONAL',  'HIGH'),
        ('Payload Evasion Testing',     'Test AV/EDR evasion with custom shellcode, obfuscation, AMSI bypass, reflective DLL injection if in scope',                 'OPTIONAL',  'MEDIUM'),
        ('Evidence Documentation',      'Screenshot every finding with: URL/host, payload, request/response, impact — log timestamps of all actions',               'THROUGHOUT','CRITICAL'),
        ('Proof-of-Concept Development','Build minimal, safe PoC for each finding — avoid destructive payloads; use canary tokens to prove access',                  'EXPLOITATION','HIGH'),
        ('CVSS Scoring',                'Assign CVSS v3.1 base score to every finding; include AV, AC, PR, UI, S, C, I, A vectors in report',                       'REPORTING', 'HIGH'),
        ('Executive Summary Writing',   'Summarise overall risk posture, top 3 findings, and remediation priorities in non-technical language for C-suite',          'REPORTING', 'HIGH'),
        ('Technical Report',            'Detail: methodology, findings with reproduction steps, evidence, CVSS, business impact, and fix recommendations per finding','REPORTING', 'CRITICAL'),
        ('Remediation Validation',      'Re-test all findings after client remediation; issue updated report confirming fixes or noting residual risk',               'POST-TEST', 'HIGH'),
        ('Clean-Up',                    'Remove all test accounts, backdoors, uploaded files, and tools from target systems after testing',                          'POST-TEST', 'CRITICAL'),
        ('Debrief',                     'Present findings to client team; explain attack paths; answer technical questions; agree remediation timelines',             'POST-TEST', 'HIGH'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'AppSec Engineer': [
        ('Threat Modelling (STRIDE)',   'Run STRIDE threat model on every new feature; document threats, mitigations, and residual risk before development starts',   'DESIGN',   'CRITICAL'),
        ('Secure Design Review',        'Review architecture diagrams for: trust boundaries, data flows, authentication points, and attack surface before coding',    'DESIGN',   'CRITICAL'),
        ('SAST Integration',            'Integrate SAST (Semgrep, SonarQube, Bandit) into CI/CD — block merges on CRITICAL/HIGH findings',                          'CI/CD',    'CRITICAL'),
        ('DAST Integration',            'Run DAST (OWASP ZAP, Burp Suite Enterprise) against staging on every release; alert on new HIGH findings',                 'CI/CD',    'HIGH'),
        ('SCA / Dependency Scanning',   'Run Snyk/Dependabot/OWASP Dependency-Check on every PR; auto-patch known CVEs in transitive dependencies',                 'CI/CD',    'HIGH'),
        ('Secrets Scanning',            'Run TruffleHog or GitLeaks in pre-commit hooks and CI — block commits containing API keys, passwords, certificates',        'CI/CD',    'CRITICAL'),
        ('SBOM Generation',             'Generate Software Bill of Materials (SBOM) in SPDX/CycloneDX format on every release; track component inventory',          'CI/CD',    'HIGH'),
        ('Secure Code Review',          'Perform manual security-focused code review on auth, crypto, file handling, and data-access modules for every release',     'REVIEW',   'CRITICAL'),
        ('Authentication Standards',    'Enforce: MFA for privileged access, PBKDF2/bcrypt/Argon2 password hashing, secure session tokens (128-bit random)',         'STANDARDS','CRITICAL'),
        ('Cryptography Standards',      'Enforce: TLS 1.3 in transit, AES-256-GCM at rest, RSA-2048+/ECDSA P-256 for signatures — ban MD5/SHA1/DES/RC4',          'STANDARDS','CRITICAL'),
        ('Security Requirements',       'Define security requirements (auth, authorisation, input validation, logging) as acceptance criteria in every user story',   'PLANNING', 'HIGH'),
        ('OWASP ASVS Assessment',       'Conduct annual ASVS Level 2/3 assessment; track compliance by category; remediate gaps with dev teams',                    'ANNUAL',   'HIGH'),
        ('Penetration Test Coordination','Coordinate annual/release pentest with external firm; triage findings; assign owners; track remediation to closure',        'ANNUAL',   'HIGH'),
        ('Security Champions Programme','Train and support dev-team security champions; run monthly threat modelling workshops and secure coding sessions',           'PROGRAMME','HIGH'),
        ('Vulnerability Management',    'Triage all reported vulns; assign CVSS scores; set SLAs (CRIT:24h, HIGH:7d, MED:30d); track to closure',                  'ONGOING',  'HIGH'),
        ('Security Testing in Sprint',  'Embed security testing tasks in each sprint; ensure devs test their own features against OWASP checklists',                'SPRINT',   'HIGH'),
        ('API Security Standards',      'Enforce: input validation schemas, rate limiting, JWT best practices, BOLA prevention, and OpenAPI contract testing',        'STANDARDS','HIGH'),
        ('Security Headers Audit',      'Audit all apps for: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy — automate via observatory.mozilla.org','QUARTERLY','MEDIUM'),
        ('Bug Bounty Management',       'Triage incoming bug bounty reports within 24h; validate, reproduce, and communicate decisions with researchers professionally','ONGOING',  'HIGH'),
        ('Security Metrics Reporting',  'Report monthly: SAST finding rate, mean-time-to-fix, open HIGH/CRIT count, DAST coverage, SCA compliance %',               'MONTHLY',  'MEDIUM'),
        ('Container Image Scanning',    'Scan all Docker images with Trivy/Grype in CI; block deployment of images with CRITICAL CVEs',                             'CI/CD',    'HIGH'),
        ('IaC Security Scanning',       'Run Checkov/tfsec/KICS on all Terraform and Kubernetes manifests before apply',                                            'CI/CD',    'HIGH'),
        ('Security Training',           'Ensure all developers complete annual OWASP Top 10 training; track completion rate; tailor to tech stack',                 'ANNUAL',   'MEDIUM'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'CISO': [
        ('Security Strategy',           'Define and maintain a 3-year information security strategy aligned to business objectives and approved by board',            'ANNUAL',   'CRITICAL'),
        ('Risk Register Ownership',     'Maintain enterprise risk register; review quarterly; ensure all HIGH/CRITICAL risks have owners and treatment plans',        'QUARTERLY','CRITICAL'),
        ('Board Reporting',             'Present security posture, incidents, risk trends, and programme metrics to board/audit committee quarterly',                 'QUARTERLY','HIGH'),
        ('Security Budget',             'Build and defend annual security budget; allocate by risk priority; track ROI on security investments',                     'ANNUAL',   'HIGH'),
        ('Security Policy Framework',   'Own and approve all security policies; review annually; ensure policies are communicated and attested by staff',             'ANNUAL',   'HIGH'),
        ('Regulatory Compliance',       'Maintain compliance with applicable regulations: GDPR, PCI-DSS, HIPAA, SOX, NIS2 — map gaps and remediate',                'ONGOING',  'CRITICAL'),
        ('Cyber Insurance',             'Review cyber insurance policy annually; ensure coverage aligns to risk profile; complete insurer questionnaires accurately', 'ANNUAL',   'HIGH'),
        ('Incident Response Governance','Own IR policy and escalation matrix; ensure CISO is notified within 1h of P1 incidents; chair post-incident reviews',       'ONGOING',  'CRITICAL'),
        ('Third-Party Risk Management', 'Establish TPRM programme; classify all vendors by data access; require security assessments for critical suppliers',         'ONGOING',  'HIGH'),
        ('Security Awareness Programme','Sponsor annual security awareness training + monthly phishing simulations; track completion and click rates',                'ONGOING',  'HIGH'),
        ('Data Classification Policy',  'Define and enforce data classification tiers (Public/Internal/Confidential/Restricted); ensure DLP controls per tier',      'ANNUAL',   'HIGH'),
        ('Business Continuity / DR',    'Ensure BCP and DR plans include cyber scenarios; test annually with tabletop exercises; validate RTO/RPO targets',          'ANNUAL',   'HIGH'),
        ('Zero Trust Strategy',         'Drive Zero Trust adoption: identity-centric access, microsegmentation, device posture checks, least privilege enforcement', 'STRATEGIC','HIGH'),
        ('Security Architecture Review','Chair security architecture review board for all major projects; enforce security-by-design gate before production',         'ONGOING',  'HIGH'),
        ('Breach Notification Planning','Know and document breach notification obligations per jurisdiction (GDPR 72h, US state laws); pre-draft templates',         'ANNUAL',   'CRITICAL'),
        ('Executive Stakeholder Mgmt',  'Build trusted relationships with CEO, CFO, CLO, CTO; translate technical risk into business impact language',               'ONGOING',  'HIGH'),
        ('Security KPIs / OKRs',        'Define measurable KPIs: mean-time-to-patch, phishing click rate, open HIGH vulns, audit findings — report monthly',        'ONGOING',  'HIGH'),
        ('Talent & Team Development',   'Hire, develop, and retain security talent; define career paths; ensure team certifications are maintained',                 'ONGOING',  'HIGH'),
        ('Threat Intelligence Programme','Commission strategic and tactical threat intel; brief board on relevant threat actor activity quarterly',                   'ONGOING',  'HIGH'),
        ('M&A Security Due Diligence',  'Lead security assessment of acquisition targets; identify inherited risk; define 100-day integration security plan',        'PER EVENT','HIGH'),
        ('Security Culture',            'Champion security culture across the organisation; recognise and reward secure behaviours; measure cultural maturity',       'ONGOING',  'HIGH'),
        ('CISO Peer Network',           'Engage with peer CISOs, ISACs, and government CERTs for intelligence sharing and benchmarking',                            'ONGOING',  'MEDIUM'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'Risk Analyst': [
        ('Risk Identification',         'Systematically identify information security risks via asset inventory, threat catalogues, and stakeholder interviews',       'ONGOING',  'CRITICAL'),
        ('Risk Assessment Methodology', 'Apply a consistent methodology (ISO 27005, NIST RMF, FAIR) for all assessments — document assumptions clearly',             'STANDARD', 'CRITICAL'),
        ('Asset Inventory',             'Maintain current inventory of all critical assets; classify by data type, owner, and criticality for risk scoping',          'ONGOING',  'HIGH'),
        ('Threat Catalogue',            'Maintain threat catalogue aligned to MITRE ATT&CK; update quarterly with emerging threat actor TTPs',                       'QUARTERLY','HIGH'),
        ('Vulnerability Assessment',    'Correlate vulnerability scanner output with asset criticality to prioritise remediation by business risk not just CVSS',     'ONGOING',  'HIGH'),
        ('Risk Register Maintenance',   'Update risk register with new risks, risk owner changes, treatment progress, and residual risk levels monthly',              'MONTHLY',  'CRITICAL'),
        ('Risk Treatment Plans',        'For each HIGH/CRITICAL risk: document accept/mitigate/transfer/avoid decision with owner, cost, and timeline',              'ONGOING',  'HIGH'),
        ('Quantitative Risk Analysis',  'Use FAIR model to quantify risk in financial terms for executive reporting — Loss Event Frequency × Loss Magnitude',         'QUARTERLY','HIGH'),
        ('Third-Party Risk Assessment', 'Assess vendors against security questionnaire (SIG Lite or CAIQ); verify SOC 2/ISO 27001 certs; score residual risk',       'PER VENDOR','HIGH'),
        ('Control Effectiveness',       'Test effectiveness of existing controls against identified risks; gap analysis against ISO 27001 or NIST CSF',               'QUARTERLY','HIGH'),
        ('Risk Appetite Statement',     'Document and maintain board-approved risk appetite by risk category; ensure risk owners know their thresholds',              'ANNUAL',   'HIGH'),
        ('Scenario Analysis',           'Run "what-if" scenario analysis for top risks: ransomware, cloud breach, insider threat, supply chain compromise',           'QUARTERLY','HIGH'),
        ('Residual Risk Tracking',      'After treatment, re-assess and document residual risk; escalate to CISO if residual risk exceeds appetite',                 'ONGOING',  'HIGH'),
        ('Regulatory Risk Mapping',     'Map risks to regulatory requirements (GDPR Art. 32, PCI DSS Req. 6, HIPAA §164.312); flag compliance gaps',                'ONGOING',  'HIGH'),
        ('Risk Reporting',              'Produce monthly risk dashboard for security leadership: risk heat map, trend analysis, top 10 open risks, treatment status', 'MONTHLY',  'HIGH'),
        ('Key Risk Indicators (KRIs)',  'Define KRIs with thresholds and owners; alert when thresholds are breached (e.g. > 20 unpatched CRITICAL CVEs)',            'ONGOING',  'HIGH'),
        ('Business Impact Analysis',    'Conduct BIA for critical processes; document RTO, RPO, MTPD; use results to prioritise risk treatment',                     'ANNUAL',   'HIGH'),
        ('Incident Risk Learning',      'Analyse closed incidents for root-cause risk factors; update risk register and controls based on lessons learned',           'POST-INC', 'HIGH'),
        ('Risk Communication',          'Present risk findings to business stakeholders in business language; avoid technical jargon; use visual risk heat maps',     'ONGOING',  'MEDIUM'),
        ('Continuous Monitoring',       'Monitor KRIs, threat intel feeds, and vulnerability data continuously — automate alerts for threshold breaches',             'ONGOING',  'HIGH'),
        ('Risk Programme Maturity',     'Assess and improve risk programme maturity against CMMI or NIST CSF tiers annually; document improvement roadmap',          'ANNUAL',   'MEDIUM'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'Security Auditor': [
        ('Audit Planning',              'Define audit scope, objectives, criteria, and methodology; obtain management approval before fieldwork begins',               'PRE-AUDIT','CRITICAL'),
        ('Independence & Objectivity',  'Declare and document any conflicts of interest; auditors must be independent of controls being tested',                      'PRE-AUDIT','CRITICAL'),
        ('Control Inventory',           'Obtain complete control framework documentation (policies, procedures, control matrices) before testing',                    'PRE-AUDIT','HIGH'),
        ('Risk-Based Audit Approach',   'Prioritise audit areas by risk rating; allocate more time to HIGH/CRITICAL risk controls; document rationale',               'PLANNING', 'HIGH'),
        ('Sampling Methodology',        'Define statistically valid sample sizes; document sampling approach (random, judgmental, systematic); justify selection',    'FIELDWORK','HIGH'),
        ('Walkthrough Procedures',      'Walk through each key process with control owner; verify understanding matches documented procedures',                       'FIELDWORK','HIGH'),
        ('Controls Testing',            'Test design effectiveness (does the control address the risk?) and operating effectiveness (is it working consistently?)',   'FIELDWORK','CRITICAL'),
        ('Access Control Review',       'Review user access lists against job roles; identify excessive privileges, dormant accounts (>90 days), and SoD conflicts', 'FIELDWORK','HIGH'),
        ('Segregation of Duties (SoD)', 'Verify critical functions are separated (e.g. payment approval ≠ payment processing); flag SoD violations with evidence',  'FIELDWORK','CRITICAL'),
        ('Change Management Testing',   'Sample system changes; verify each has: approval, testing, backout plan, and post-implementation review documentation',     'FIELDWORK','HIGH'),
        ('Patch Management Review',     'Verify patching SLAs are met; sample CRITICAL/HIGH CVEs; check time from disclosure to remediation against policy',         'FIELDWORK','HIGH'),
        ('Backup & Recovery Testing',   'Verify backup procedures; test a sample restore; confirm RTO/RPO targets were met in last DR test',                         'FIELDWORK','HIGH'),
        ('Logical Access Review',       'Review privileged account inventory; verify MFA enforcement; check shared accounts and service account password rotation',  'FIELDWORK','CRITICAL'),
        ('Physical Security Review',    'Assess data centre access controls, CCTV coverage, visitor logs, and clean desk compliance if in scope',                    'FIELDWORK','MEDIUM'),
        ('Evidence Collection',         'Collect sufficient, appropriate, and relevant evidence for every finding; maintain chain of custody; store securely',        'FIELDWORK','CRITICAL'),
        ('Finding Classification',      'Rate each finding by severity (Critical/High/Medium/Low) using a documented, consistent methodology',                        'REPORTING','HIGH'),
        ('Root Cause Analysis',         'Identify root cause (not just symptom) of each finding — e.g. "no policy" vs "policy exists but not enforced"',            'REPORTING','HIGH'),
        ('Management Response',         'Obtain written management response for every finding: agree/disagree, remediation action, owner, and target date',          'REPORTING','HIGH'),
        ('Audit Report Writing',        'Write clear, factual, evidence-based findings with: condition, criteria, cause, effect, and recommendation',                'REPORTING','CRITICAL'),
        ('Follow-Up Audit',             'Track remediation of all findings; conduct follow-up testing to verify closure; escalate overdue items to audit committee', 'POST-AUDIT','HIGH'),
        ('Audit Trail',                 'Maintain complete audit work papers: all procedures performed, evidence obtained, and conclusions reached — retain per policy','ONGOING', 'CRITICAL'),
        ('Regulatory Compliance Checks','Map audit findings to applicable regulations and standards (ISO 27001, SOC 2, GDPR, PCI-DSS) in the audit report',         'REPORTING','HIGH'),
        ('Quality Assurance Review',    'Conduct peer review of all audit work papers and reports before issuance; ensure findings are supported by evidence',        'REPORTING','HIGH'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'Information Security Auditor': [
        ('IS Audit Charter',            'Ensure IS audit function has a board-approved charter defining scope, authority, independence, and responsibilities',         'GOVERNANCE','CRITICAL'),
        ('IS Audit Universe',           'Maintain a comprehensive IS audit universe covering all systems, processes, and entities; update with new risks annually',    'PLANNING', 'HIGH'),
        ('ISACA Standards Compliance',  'Conduct all audits in accordance with ISACA IS Audit Standards (ITAF) and IIA Standards where applicable',                  'STANDARD', 'CRITICAL'),
        ('System Acquisition Review',   'Audit new system implementations: security requirements, UAT evidence, data migration controls, and go-live approval',       'PROJECT',  'HIGH'),
        ('IT General Controls (ITGC)',  'Test ITGCs: logical access, change management, computer operations, and data backup for all in-scope systems',               'ANNUAL',   'CRITICAL'),
        ('Application Controls Testing','Test automated application controls: input validation, processing integrity, output controls, and interface controls',        'ANNUAL',   'CRITICAL'),
        ('Data Integrity Review',       'Verify completeness, accuracy, and validity of data in critical systems; test data migration and interface reconciliations',  'ONGOING',  'HIGH'),
        ('Identity & Access Management','Audit IAM processes: joiner/mover/leaver controls, access certification, privileged access reviews, SoD matrix enforcement','QUARTERLY','CRITICAL'),
        ('Encryption Controls Review',  'Verify encryption standards in use; review key management procedures; check certificate expiry and rotation processes',      'ANNUAL',   'HIGH'),
        ('Database Security Audit',     'Review DB user accounts, privileges, audit logging, patching, and configuration against CIS benchmark',                     'ANNUAL',   'HIGH'),
        ('Network Security Audit',      'Review firewall rule sets, network segmentation, IDS/IPS configuration, and wireless security controls',                    'ANNUAL',   'HIGH'),
        ('Cloud Security Audit',        'Audit cloud configuration against CIS Benchmarks; review IAM policies, S3 permissions, logging, and network controls',      'ANNUAL',   'CRITICAL'),
        ('Business Continuity Audit',   'Review and test BCP/DR documentation; verify last test results, RTO/RPO achievement, and recovery procedure currency',      'ANNUAL',   'HIGH'),
        ('Security Awareness Audit',    'Verify training completion rates; review phishing simulation results; assess effectiveness of awareness programme',          'ANNUAL',   'MEDIUM'),
        ('Vendor/Third-Party Audit',    'Audit critical vendors: review contracts, SLAs, right-to-audit clauses, and last security assessment findings',             'ANNUAL',   'HIGH'),
        ('Incident Management Audit',   'Review incident management procedures; sample closed incidents for: timeliness, escalation, root cause, and lessons learned','ANNUAL',  'HIGH'),
        ('Vulnerability Management Audit','Verify scanning coverage, remediation SLA compliance, and exception approval processes for unpatched systems',             'QUARTERLY','HIGH'),
        ('Configuration Management',    'Audit system hardening against CIS baselines; verify configuration change control processes are followed',                   'ANNUAL',   'HIGH'),
        ('Data Privacy Controls',       'Audit data retention, disposal, consent management, and subject access request processes for GDPR/privacy compliance',      'ANNUAL',   'CRITICAL'),
        ('Audit Finding Tracking',      'Maintain findings tracker with status, owner, due date; escalate overdue HIGH/CRITICAL items to IS Steering Committee',     'ONGOING',  'HIGH'),
        ('Continuous Auditing',         'Implement continuous auditing scripts for: failed logins, privileged access usage, large data transfers, config changes',   'ONGOING',  'HIGH'),
        ('Audit Quality Assurance',     'Subject audit work to internal QA review; participate in external quality assessment of IS audit function every 5 years',   'ONGOING',  'HIGH'),
        ('CISA Exam Domains Coverage',  'Ensure audit work covers all 5 CISA domains: IS Audit Process, Governance, Acquisition, Operations, Protection of Assets',  'ONGOING',  'MEDIUM'),
    ],

    # ══════════════════════════════════════════════════════════════════════
    'Cloud Security Engineer': [
        ('IAM Least Privilege',         'Audit all IAM roles/policies; eliminate wildcard permissions; implement permission boundaries; run IAM Access Analyzer',     'ONGOING',  'CRITICAL'),
        ('MFA Enforcement',             'Enforce MFA for all human IAM users; use hardware tokens for root/break-glass accounts; never allow console access without MFA','ONGOING','CRITICAL'),
        ('Root Account Security',       'AWS root: no access keys; MFA enabled; account contact email monitored; root usage triggers real-time alert',               'ONGOING',  'CRITICAL'),
        ('Network Security',            'Review Security Groups/NSGs: no 0.0.0.0/0 on SSH/RDP/DB ports; use private subnets for all backend services',              'ONGOING',  'CRITICAL'),
        ('Public Storage Audit',        'Audit S3/Azure Blob/GCS buckets for public access; enable Block Public Access at org level; use Macie for PII detection',   'ONGOING',  'CRITICAL'),
        ('Encryption at Rest',          'Verify KMS/CMEK encryption on: EBS, RDS, DynamoDB, S3, Secrets Manager — prefer customer-managed keys over service-managed','ONGOING', 'HIGH'),
        ('Encryption in Transit',       'Enforce TLS 1.2+ on all load balancers, RDS, ElastiCache, API Gateway — reject HTTP and older TLS versions',               'ONGOING',  'HIGH'),
        ('CloudTrail / Audit Logging',  'Enable CloudTrail in all regions with log file validation; ship to centralised S3 with Object Lock; alert on management events','ONGOING','CRITICAL'),
        ('Config & Drift Detection',    'Enable AWS Config / Azure Policy with rules for all CIS benchmark checks; alert on non-compliant resource changes',          'ONGOING',  'HIGH'),
        ('GuardDuty / Defender',        'Enable GuardDuty in all AWS accounts/regions; configure findings export to SIEM; review findings daily',                   'ONGOING',  'HIGH'),
        ('CSPM Tool',                   'Deploy CSPM (Prisma Cloud, Wiz, Orca, or Security Hub) for continuous posture scoring across all cloud accounts',           'ONGOING',  'HIGH'),
        ('Secrets Management',          'Centralise all secrets in AWS Secrets Manager/Azure Key Vault; rotate automatically; never store secrets in env vars or code','ONGOING','CRITICAL'),
        ('Container Security',          'Scan all container images with Trivy/ECR scanning; enforce no-root, read-only FS, dropped capabilities in pod specs',       'ONGOING',  'HIGH'),
        ('Kubernetes RBAC',             'Audit K8s RBAC: no ClusterAdmin bindings for apps; use namespaced roles; run kubectl-who-can regularly',                   'ONGOING',  'CRITICAL'),
        ('Infrastructure as Code Sec',  'Run Checkov/tfsec/KICS on all IaC in CI; enforce IaC-only changes (no manual console changes) via SCPs/policies',          'ONGOING',  'HIGH'),
        ('IMDSv2 Enforcement',          'Require IMDSv2 on all EC2 instances via SCP; prevents SSRF attacks from stealing instance role credentials',               'ONGOING',  'CRITICAL'),
        ('VPC Flow Logs',               'Enable VPC Flow Logs on all VPCs; ship to SIEM; alert on unusual inter-VPC traffic or connections to threat-intel IPs',    'ONGOING',  'HIGH'),
        ('Backup & Recovery',           'Verify automated backups with encryption; test restoration quarterly; use AWS Backup Vault Lock for immutable backups',     'ONGOING',  'HIGH'),
        ('Identity Federation',         'Use SSO/federation (AWS SSO, Azure AD) instead of long-lived IAM users; enforce session duration limits',                  'ONGOING',  'HIGH'),
        ('Service Control Policies',    'Implement AWS SCPs or Azure Policy to: deny root usage, restrict regions, prevent public S3, block unapproved services',    'ONGOING',  'CRITICAL'),
        ('Patch Management',            'Use AWS SSM Patch Manager / Azure Update Manager for automated patching; enforce CRITICAL patch SLA of 72 hours',          'ONGOING',  'HIGH'),
        ('DDoS Protection',             'Enable AWS Shield Advanced / Azure DDoS Protection on public endpoints; configure WAF rules for OWASP Top 10',             'ONGOING',  'HIGH'),
        ('Cost Anomaly Detection',      'Enable cost anomaly alerts — unexpected cost spikes often indicate crypto-mining from compromised credentials',              'ONGOING',  'MEDIUM'),
        ('Well-Architected Review',     'Run AWS Well-Architected Tool / Azure Advisor Security pillar reviews annually; remediate HIGH risk findings',              'ANNUAL',   'HIGH'),
        ('Cloud IR Playbooks',          'Maintain cloud-specific IR playbooks: compromised IAM key, public S3, cryptominer, ransomware — test with tabletop exercises','ANNUAL',  'HIGH'),
    ],
}


@role_checklists_bp.route('/role-checklists', methods=['GET', 'POST'])
def role_checklists():
    roles       = list(ROLE_CHECKLISTS.keys())
    selected    = request.form.get('role', roles[0]) if request.method == 'POST' else roles[0]
    checklist   = ROLE_CHECKLISTS.get(selected, [])
    meta        = ROLE_META.get(selected, {})

    # Count by severity
    counts = {
        'CRITICAL': sum(1 for *_, s in checklist if s == 'CRITICAL'),
        'HIGH':     sum(1 for *_, s in checklist if s == 'HIGH'),
        'MEDIUM':   sum(1 for *_, s in checklist if s == 'MEDIUM'),
    }
    # Count by frequency
    freq_counts = {}
    for _, _, freq, _ in checklist:
        freq_counts[freq] = freq_counts.get(freq, 0) + 1

    return render_template(
        'secure/role_checklists.html',
        roles=roles,
        selected=selected,
        checklist=checklist,
        meta=meta,
        counts=counts,
        freq_counts=freq_counts,
        role_meta=ROLE_META,
    )
