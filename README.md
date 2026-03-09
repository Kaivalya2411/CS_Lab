# 🔐 OWASP VulnLab — Security Training Application

> **⚠ WARNING: This application is INTENTIONALLY INSECURE.**
> Deploy ONLY in an isolated, local lab environment. Never expose to the public internet.

A hands-on web security training lab built with Python/Flask demonstrating **13 OWASP Top 10 vulnerabilities** with working exploits, plus a **secure reference implementation** with 15 security tools.

---

## 📁 Project Structure

```
vulnlab/
│
├── vulnerable_app.py            ← Intentionally insecure app  (port 5000)
├── secure_app.py                ← Secure reference + tools    (port 5001)
├── requirements.txt
├── README.md
│
├── config/
│   ├── __init__.py
│   └── settings.py              ← VulnerableConfig / SecureConfig / TestConfig
│
├── database/
│   ├── __init__.py
│   ├── db_vulnerable.py         ← Vuln DB schema + seed (plain-text passwords, PII)
│   └── db_secure.py             ← Secure DB schema + seed (PBKDF2 hashed)
│
├── modules/
│   ├── __init__.py
│   ├── shared.py
│   │
│   ├── vulnerable_app_modules/  ← 12 Flask Blueprints (one per vulnerability)
│   │   ├── sqli.py              A03 — SQL Injection
│   │   ├── xss.py               A03 — Cross-Site Scripting
│   │   ├── broken_auth.py       A07 — Broken Authentication
│   │   ├── idor.py              A01 — IDOR / Broken Access Control
│   │   ├── misconfig.py         A05 — Security Misconfiguration
│   │   ├── jwt_attacks.py       A02 — JWT Vulnerabilities
│   │   ├── file_upload.py       A04 — Unrestricted File Upload
│   │   ├── ssrf.py              A10 — Server-Side Request Forgery
│   │   ├── weak_crypto.py       A02 — Weak Cryptography
│   │   ├── xxe.py               A05 — XML External Entity
│   │   ├── cmd_injection.py     A03 — OS Command Injection
│   │   └── api_vuln.py          A01/A04 — BOLA + Mass Assignment
│   │
│   └── secure_app_modules/      ← 13 Flask Blueprints (security tools)
│       ├── jwt_analyzer.py      JWT decoder + security analysis
│       ├── hash_analyzer.py     MD5/SHA1/PBKDF2 comparison
│       ├── encryption.py        XOR/ROT13/Base64/AES-256 playground
│       ├── cloud_security.py    AWS/Azure/GCP security checklist
│       ├── cve_lookup.py        CVE database (Log4Shell, EternalBlue, etc.)
│       ├── incident_response.py IR playbooks (SQLi, ransomware, S3 exposure)
│       ├── threat_model.py      STRIDE threat modelling
│       ├── risk_calculator.py   OWASP risk rating calculator
│       ├── compliance.py        NIST/ISO 27001/SOC2/PCI-DSS mapper
│       ├── code_review.py       Python/Node.js/IaC security checklists
│       ├── pentest_report.py    Pentest report generator (PDF-printable)
│       ├── recon.py             DNS / port scan / header analysis
│       └── secure_api.py        Secure REST API (BOLA prevention demo)
│
├── templates/
│   ├── vulnerable/              ← Templates for port 5000
│   │   ├── base.html            Master layout (links static/css/main.css)
│   │   └── *.html               19 page templates
│   └── secure/
│       ├── base.html            Override (extends vulnerable/base.html)
│       └── *.html               27 page templates
│
├── static/
│   └── css/
│       └── main.css             Shared stylesheet (dark terminal theme)
│
├── tests/
│   ├── conftest.py
│   ├── test_vulnerable_app.py   ← Asserts exploits WORK (vulnerabilities present)
│   └── test_secure_app.py       ← Asserts attacks are BLOCKED (controls working)
│
├── vulnlab.db                   ← Auto-created on first run (vulnerable)
└── vulnlab_secure.db            ← Auto-created on first run (secure)
```

---

## 🚀 Setup & Installation

```bash
# 1. Clone / extract
cd vulnlab

# 2. Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run both apps (two separate terminals)
python vulnerable_app.py          # http://127.0.0.1:5000
python secure_app.py              # http://127.0.0.1:5001
```

---

## 🔑 Test Credentials

### Vulnerable App (port 5000) — plain-text passwords
| Username | Password   | Role  |
|----------|------------|-------|
| admin    | admin123   | admin |
| alice    | password1  | user  |
| bob      | bob123     | user  |
| charlie  | letmein    | user  |

### Secure App (port 5001) — PBKDF2 hashed
| Username | Password        | Role  |
|----------|-----------------|-------|
| admin    | Admin$ecure!99  | admin |
| alice    | Alice$ecure!77  | user  |
| bob      | Bob$ecure!55    | user  |

---

## 💥 Vulnerability Guide

### A01 — Broken Access Control
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `idor.py` | `GET /note/<id>` | Any user reads any private note |
| `idor.py` | `GET /user/<id>` | Dumps SSN, credit card, plain password |
| `api_vuln.py` | `PUT /api/v1/notes/<id>` | Modify anyone's note without auth |

### A02 — Cryptographic Failures
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `weak_crypto.py` | `GET /crypto` | Passwords stored plain-text, MD5 available |
| `jwt_attacks.py` | `GET /jwt-login` | Weak HMAC secret `weakjwtsecret` |

### A03 — Injection
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `sqli.py` | `POST /login` | `' OR '1'='1' --` bypasses auth |
| `sqli.py` | `GET /search` | `' UNION SELECT id,username,password FROM users--` |
| `xss.py` | `POST /comment` | `<script>alert(document.cookie)</script>` |
| `cmd_injection.py` | `POST /cmd-injection` | `127.0.0.1; whoami` |

### A04 — Insecure Design / File Upload
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `file_upload.py` | `POST /upload` | Upload `shell.php`, path traversal in filename |
| `api_vuln.py` | `POST /api/v1/register` | `{"role":"admin"}` in JSON body |

### A05 — Misconfiguration / XXE
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `misconfig.py` | `GET /config` | Leaks SECRET_KEY + all env vars |
| `misconfig.py` | `GET /backup` | Downloads entire SQLite database |
| `xxe.py` | `POST /xxe` | `<!ENTITY xxe SYSTEM "file:///etc/passwd">` |

### A07 — Broken Auth
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `broken_auth.py` | `GET /admin` | Forge cookie with `flask-unsign --secret secret123` |
| `jwt_attacks.py` | `GET /jwt-admin` | alg:none bypass — empty signature accepted |

### A10 — SSRF
| Module | Endpoint | Exploit |
|--------|----------|---------|
| `ssrf.py` | `POST /ssrf` | `http://169.254.169.254/latest/meta-data/` (AWS metadata) |

---

## 🛡 Security Tools (Port 5001)

| Route | Tool |
|-------|------|
| `/jwt-analyzer` | Decode any JWT, detect alg:none / weak secrets |
| `/hash-analyzer` | MD5 vs SHA1 vs PBKDF2 side-by-side |
| `/encryption` | XOR / ROT13 / Base64 vs AES-256 |
| `/cve-lookup` | Searchable CVE database (Log4Shell, EternalBlue, etc.) |
| `/cloud-security` | AWS / Azure / GCP hardening checklists |
| `/incident-response` | SQLi, credential, S3 exposure, ransomware playbooks |
| `/recon` | DNS lookup, port scan, HTTP header analysis |
| `/threat-model` | Interactive STRIDE modelling |
| `/risk-calculator` | OWASP 16-factor risk scoring |
| `/compliance` | Map findings to NIST/ISO 27001/SOC2/PCI-DSS/ASVS |
| `/code-review` | Python, Node.js, IaC security checklists |
| `/pentest-report` | Professional report generator (print to PDF) |
| `/password-checker` | 7-factor strength analyser |
| `/compare` | Vulnerable vs secure code side-by-side |
| `/audit-log` | Admin view of all security events |

---

## 🧪 Running Tests

```bash
pip install pytest pytest-cov

# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ -v --cov=. --cov-report=term-missing

# Vulnerable app tests (verify exploits work)
pytest tests/test_vulnerable_app.py -v

# Secure app tests (verify defences work)
pytest tests/test_secure_app.py -v
```

---

## ⚙ Configuration

Both apps load config from `config/settings.py`:

```python
# Vulnerable app — hardcoded insecure defaults (intentional)
class VulnerableConfig:
    SECRET_KEY  = "secret123"   # !! Weak — forgeable with flask-unsign
    DEBUG       = True          # !! Stack traces exposed to users

# Secure app — reads from environment variables
class SecureConfig:
    SECRET_KEY  = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    DEBUG       = False
```

Override the secure app's secret key:
```bash
export SECRET_KEY="your-long-random-secret"
python secure_app.py
```

---

## 📚 Learning Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [HackTricks](https://book.hacktricks.xyz/)
- [flask-unsign](https://github.com/Paradoxis/Flask-Unsign) — session cookie forging tool

---

## ⚠ Legal & Ethical Notice

This application is for **educational purposes only**. Only use it in an environment you own or have explicit written permission to test. Unauthorised security testing is illegal in most jurisdictions.
