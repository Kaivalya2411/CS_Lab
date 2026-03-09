"""
modules/secure_app_modules/code_review.py
SECURITY TOOL: Language-specific Security Code Review Checklist
  12 languages / stacks with 10-20 checks each, severity-rated.
"""
from flask import Blueprint, request, render_template

code_review_bp = Blueprint('code_review', __name__)

CODE_REVIEW = {

    # ── 1 ─────────────────────────────────────────────────────────────────
    'Python / Flask': [
        ('SQL Queries',              'Use parameterized queries / ORM — NEVER f-strings or % in SQL',                                           'CRITICAL'),
        ('Template Rendering',       'Avoid {{ var | safe }}; never use render_template_string() with user data',                               'CRITICAL'),
        ('Secret Key',               'app.secret_key must NEVER be hardcoded — use os.environ or a secrets manager',                           'CRITICAL'),
        ('subprocess / shell=True',  'Never pass user input to subprocess with shell=True — use a list instead',                               'CRITICAL'),
        ('Pickle Deserialisation',   'Never unpickle user-supplied bytes — attackers can achieve RCE via crafted payloads',                     'CRITICAL'),
        ('JWT Verification',         'Always pass algorithms=["HS256"] to jwt.decode() — never trust the token\'s own alg header',             'CRITICAL'),
        ('XML Parsing (XXE)',        'Use defusedxml; never parse user XML with stdlib xml.etree or lxml resolve_entities=True',                'CRITICAL'),
        ('Debug Mode',               'DEBUG=True MUST be False in production — leaks stack traces + interactive debugger',                     'HIGH'),
        ('Input Validation',         'Validate and sanitize request.args / request.form / request.json before use',                            'HIGH'),
        ('File Operations',          'Use werkzeug.utils.secure_filename(); validate extensions; store outside web root',                      'HIGH'),
        ('CSRF Protection',          'All state-changing POST/PUT/DELETE forms must include a CSRF token',                                     'HIGH'),
        ('Session Security',         'Set SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SAMESITE="Lax"',                          'HIGH'),
        ('CORS Policy',              'Never set Access-Control-Allow-Origin: * with credentials=True',                                        'HIGH'),
        ('Dependency Audit',         'Run pip audit or safety check — pin all versions in requirements.txt',                                   'HIGH'),
        ('Error Handling',           'Never expose stack traces or raw DB errors to users in production',                                      'MEDIUM'),
        ('Regex (ReDoS)',            'Avoid nested quantifiers like (a+)+ — test with long/malformed inputs',                                 'MEDIUM'),
        ('Logging Sensitive Data',   'Never log passwords, tokens, SSNs, or credit cards — scrub before writing logs',                        'MEDIUM'),
        ('Open Redirect',            'Validate redirect URLs against an allowlist; never use raw next= parameter',                            'MEDIUM'),
        ('Mass Assignment',          'Whitelist accepted fields explicitly — never pass request.json directly to ORM',                         'HIGH'),
        ('Rate Limiting',            'Apply rate limits on login, register, password reset, and API endpoints',                                'HIGH'),
    ],

    # ── 2 ─────────────────────────────────────────────────────────────────
    'JavaScript / Node.js': [
        ('eval() / Function()',      'Never pass user input to eval(), new Function(), setTimeout(string), or vm.runInNewContext()',            'CRITICAL'),
        ('SQL Injection',            'Use parameterized queries (pg, mysql2) — never template literals in SQL strings',                        'CRITICAL'),
        ('Child Process exec()',     'Never pass user input to exec() / execSync() — use execFile() with argument array',                     'CRITICAL'),
        ('XSS via innerHTML',        'Never assign user data to .innerHTML, .outerHTML, document.write() — use .textContent',                 'CRITICAL'),
        ('Prototype Pollution',      'Sanitize deep-merge inputs; use Object.create(null) for hash maps; check __proto__ / constructor',      'HIGH'),
        ('Path Traversal',           'Use path.resolve() and assert result starts with allowed base directory',                                'HIGH'),
        ('NoSQL Injection',          'Sanitize MongoDB query operators ($where, $gt, $regex) from user-controlled JSON',                      'HIGH'),
        ('JWT Verification',         'Specify algorithms server-side; reject alg:none; use RS256 for multi-service tokens',                   'CRITICAL'),
        ('Dependency Audit',         'Run npm audit --production; use Snyk or Dependabot; pin lockfile',                                      'HIGH'),
        ('Helmet.js Headers',        'Apply helmet() middleware: CSP, X-Frame-Options, HSTS, nosniff, etc.',                                 'HIGH'),
        ('CORS Configuration',       'Whitelist specific origins; never origin: * with credentials: true',                                    'HIGH'),
        ('ReDoS',                    'Avoid catastrophically backtracking patterns like (a+)+ — test with validator.js',                      'MEDIUM'),
        ('Deserialization',          'Never deserialize untrusted data with node-serialize or serialize-javascript',                           'CRITICAL'),
        ('Environment Variables',    'Never commit .env files; use dotenv only locally; use secrets manager in production',                   'HIGH'),
        ('SSRF via axios/fetch',     'Validate and allowlist URLs before making server-side HTTP requests',                                   'HIGH'),
        ('Open Redirect',            'Validate redirect targets against an explicit allowlist before res.redirect()',                          'MEDIUM'),
        ('Session Fixation',         'Call req.session.regenerate() after successful login',                                                  'HIGH'),
        ('Click Jacking',            'Set X-Frame-Options: DENY or CSP frame-ancestors \'none\'',                                            'MEDIUM'),
        ('Logging PII',              'Strip passwords and tokens before passing to logger (e.g. winston / pino)',                             'MEDIUM'),
        ('Mass Assignment (ORM)',    'Use explicit field selection in Mongoose/Sequelize — never Model.create(req.body)',                      'HIGH'),
    ],

    # ── 3 ─────────────────────────────────────────────────────────────────
    'Java / Spring Boot': [
        ('SQL Injection',            'Use JPA/Hibernate named params or PreparedStatement — never string concatenation',                       'CRITICAL'),
        ('Deserialization (RCE)',    'Disable Java native deserialization where possible; use Jackson with type restrictions',                  'CRITICAL'),
        ('XXE Injection',            'Disable DOCTYPE/external entities: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)', 'CRITICAL'),
        ('SpEL Injection',           'Never evaluate user input with SpelExpressionParser — use literal values only',                         'CRITICAL'),
        ('CSRF (Spring Security)',   'Ensure CsrfFilter is enabled; don\'t disable csrf() in SecurityConfig without JWT alt',                 'HIGH'),
        ('Authentication Config',   'Never use .permitAll() on sensitive endpoints; review each HttpSecurity rule',                           'CRITICAL'),
        ('Password Storage',        'Use BCryptPasswordEncoder (strength ≥ 12) or Argon2PasswordEncoder — never MD5/SHA1',                   'CRITICAL'),
        ('Actuator Exposure',        'Disable or restrict /actuator endpoints in production — never expose /actuator/env or /actuator/heapdump', 'CRITICAL'),
        ('SSRF via RestTemplate',   'Validate URLs against an allowlist before RestTemplate/WebClient requests',                              'HIGH'),
        ('Path Traversal',           'Validate file paths with Paths.get().normalize().startsWith(baseDir)',                                   'HIGH'),
        ('Open Redirect',            'Validate redirect URLs; never return HttpServletResponse.sendRedirect(userInput)',                       'MEDIUM'),
        ('Log4Shell Mitigation',    'Ensure Log4j ≥ 2.17.1; set log4j2.formatMsgNoLookups=true; validate all transitive deps',               'CRITICAL'),
        ('JWT (jjwt)',               'Always call .requireAlgorithm(SignatureAlgorithm.HS256) — never parse without verification',            'CRITICAL'),
        ('Dependency Check',         'Run OWASP Dependency-Check plugin in Maven/Gradle CI pipeline',                                         'HIGH'),
        ('CORS (Spring)',            'Define CorsConfigurationSource bean explicitly — never use @CrossOrigin("*") with auth',                'HIGH'),
        ('Sensitive Logging',        'Mask passwords/tokens in @ControllerAdvice exception handlers and AOP logging',                         'MEDIUM'),
        ('Mass Assignment (@Valid)', 'Use DTOs with @Valid — never bind request directly to JPA @Entity',                                    'HIGH'),
        ('HTTPS Enforcement',        'Redirect HTTP→HTTPS in SecurityConfig; set HSTS header; use secure cookies',                           'HIGH'),
        ('Thread Safety',            'Avoid shared mutable state in @Service/@Component — prefer stateless beans',                            'MEDIUM'),
        ('Jar Signing / Integrity',  'Use Maven Enforcer or Gradle dependency verification to detect tampered deps',                          'MEDIUM'),
    ],

    # ── 4 ─────────────────────────────────────────────────────────────────
    'PHP': [
        ('SQL Injection',            'Use PDO with prepare()/bindParam() — NEVER mysql_query() or string concat in queries',                   'CRITICAL'),
        ('XSS Output Encoding',     'Always htmlspecialchars($val, ENT_QUOTES, "UTF-8") before echoing user data',                            'CRITICAL'),
        ('File Inclusion (LFI/RFI)','Never pass user input to include/require — use a whitelist map of allowed files',                        'CRITICAL'),
        ('eval() / exec()',          'Never eval() user input; never pass user input to exec(), system(), passthru(), shell_exec()',           'CRITICAL'),
        ('Deserialization (unserialize)', 'Never call unserialize() on user data — use JSON; check for POP chain gadgets',                    'CRITICAL'),
        ('Password Hashing',         'Use password_hash(BCRYPT) / password_verify() — never MD5/SHA1 for passwords',                         'CRITICAL'),
        ('Session Security',        'session.cookie_httponly=1, session.cookie_secure=1, session.use_strict_mode=1 in php.ini',               'HIGH'),
        ('CSRF Tokens',              'Generate and validate per-form CSRF tokens for all state-changing requests',                             'HIGH'),
        ('File Upload',              'Validate MIME type via finfo_file() NOT $_FILES["type"]; rename uploaded files; store outside webroot', 'HIGH'),
        ('Path Traversal',           'Use realpath() and assert result is within allowed base path',                                          'HIGH'),
        ('XML Parsing',              'Set LIBXML_NOENT disabled; use DOMDocument without external entity loading',                            'HIGH'),
        ('open_basedir',             'Set open_basedir to restrict file access to application directory',                                     'HIGH'),
        ('Error Display',            'display_errors=Off in production; log_errors=On; never expose stack traces',                           'HIGH'),
        ('Type Juggling',            'Use strict comparison === instead of ==; beware 0 == "admin" → true in loose mode',                    'HIGH'),
        ('SSRF via curl',            'Validate and allowlist URLs before curl_exec(); set CURLOPT_PROTOCOLS restrictions',                   'HIGH'),
        ('Object Injection',         'Audit all classes for magic methods (__wakeup, __destruct, __toString) as gadget chains',               'HIGH'),
        ('Composer Audit',           'Run composer audit in CI pipeline — check for known CVEs in all packages',                             'HIGH'),
        ('HTTP Headers',             'Set X-Frame-Options, X-Content-Type-Options, CSP via header() calls or web server config',             'MEDIUM'),
        ('Upload Race Condition',    'Rename uploaded file atomically before processing; use random temp names',                              'MEDIUM'),
        ('Symlink Attack',           'Avoid following symlinks in file operations on user-controlled paths',                                  'MEDIUM'),
    ],

    # ── 5 ─────────────────────────────────────────────────────────────────
    'Go': [
        ('SQL Injection',            'Use database/sql with ? placeholders — never fmt.Sprintf() in queries',                                 'CRITICAL'),
        ('Command Injection',        'Use exec.Command("cmd", arg1, arg2) with separate args — never exec.Command("sh", "-c", userInput)',     'CRITICAL'),
        ('Template Injection',       'Use html/template NOT text/template for HTML output — text/template does NOT escape HTML',              'CRITICAL'),
        ('Path Traversal',           'Use filepath.Clean() and assert path starts with allowed base using strings.HasPrefix()',               'HIGH'),
        ('Goroutine Data Race',      'Run tests with -race flag; protect shared state with sync.Mutex or sync/atomic',                       'HIGH'),
        ('Deserialization',          'Audit gob.Decode() on untrusted data — prefer JSON with strict struct binding',                         'HIGH'),
        ('TLS Config',               'Use tls.Config{MinVersion: tls.VersionTLS12}; never InsecureSkipVerify: true in production',           'CRITICAL'),
        ('SSRF via http.Get()',      'Validate URLs against an allowlist before net/http client requests',                                    'HIGH'),
        ('Integer Overflow',         'Check integer conversions — Go does not panic on overflow; validate range before int32/uint16 casts',   'MEDIUM'),
        ('Error Wrapping Leakage',  'Use fmt.Errorf("...: %w", err) carefully — don\'t expose internal paths/DB details to callers',        'MEDIUM'),
        ('JWT (golang-jwt)',         'Always pass jwt.WithValidMethods([]string{"HS256"}) — reject alg:none tokens',                         'CRITICAL'),
        ('Secrets in Code',          'Use envconfig or Vault SDK — never hard-code credentials in source files or config YAMLs',             'CRITICAL'),
        ('HTTP Timeouts',            'Always set ReadTimeout, WriteTimeout, IdleTimeout on http.Server — default is no timeout',             'HIGH'),
        ('CORS (rs/cors)',           'Explicitly configure AllowedOrigins — never AllowAll: true with credentials',                          'HIGH'),
        ('Dependency Audit',         'Run govulncheck ./... in CI; use go mod verify to detect tampered modules',                            'HIGH'),
        ('Panic Recovery',           'Use defer/recover middleware to catch panics — never let panics crash production servers',             'MEDIUM'),
        ('Log Injection',            'Sanitize newlines from user input before logging — attackers can inject fake log entries',             'MEDIUM'),
    ],

    # ── 6 ─────────────────────────────────────────────────────────────────
    'C / C++': [
        ('Buffer Overflow',          'Use bounds-checked functions: strncpy, strncat, snprintf — never gets(), strcpy(), sprintf()',           'CRITICAL'),
        ('Integer Overflow / Underflow', 'Check arithmetic before casting; use __builtin_add_overflow() or SafeInt library',                  'CRITICAL'),
        ('Format String',            'Never printf(user_input) — always printf("%s", user_input)',                                            'CRITICAL'),
        ('Use After Free',           'Set pointers to NULL after free(); use AddressSanitizer (-fsanitize=address) in CI',                   'CRITICAL'),
        ('Null Pointer Dereference', 'Check all malloc/calloc return values before use; enable -fno-delete-null-pointer-checks',             'HIGH'),
        ('Race Conditions',          'Use pthread_mutex_lock / std::mutex around shared state; run ThreadSanitizer in CI',                   'HIGH'),
        ('Heap Corruption',          'Enable FORTIFY_SOURCE=2; compile with -D_FORTIFY_SOURCE=2 -O2',                                        'HIGH'),
        ('Compiler Hardening',       'Use: -Wall -Wextra -fstack-protector-strong -pie -fPIE -Wformat -Werror=format-security',             'HIGH'),
        ('Dangerous Functions',      'Audit for: gets, scanf("%s"), memcpy without bounds, strtok in multi-threaded code',                   'HIGH'),
        ('Signed/Unsigned Mismatch', 'Avoid comparing signed and unsigned integers — enable -Wsign-compare',                                 'MEDIUM'),
        ('Uninitialized Variables',  'Always initialize variables; enable -Wuninitialized; use Valgrind in CI',                              'HIGH'),
        ('Insecure Randomness',      'Use /dev/urandom or getrandom() syscall — never rand() / srand(time()) for security purposes',        'HIGH'),
        ('Sensitive Data in Memory', 'Use memset_s() or explicit_bzero() to clear passwords — compilers may optimize away memset()',        'HIGH'),
        ('Shell Injection (system())', 'Never call system(userInput); use execve() with argument array instead',                             'CRITICAL'),
        ('Static Analysis',          'Run Coverity, cppcheck, or clang-tidy in CI pipeline',                                                'HIGH'),
        ('Fuzzing',                  'Fuzz all input-parsing code with libFuzzer or AFL++ — catch memory bugs before attackers do',          'HIGH'),
    ],

    # ── 7 ─────────────────────────────────────────────────────────────────
    'Ruby on Rails': [
        ('SQL Injection',            'Use ActiveRecord with ? placeholders or named binds — never string interpolation in where()',            'CRITICAL'),
        ('XSS via raw()',            'Never use .html_safe or raw() on user input; audit all ERB templates for <%= raw %>',                  'CRITICAL'),
        ('Mass Assignment',          'Use strong_parameters: explicitly permit() fields — never permit!() or attr_accessible for all',       'CRITICAL'),
        ('CSRF Protection',          'Keep protect_from_forgery with: :exception enabled — never skip_before_action :verify_authenticity_token', 'HIGH'),
        ('Command Injection',        'Use system("cmd", arg) with separate arg — never system("cmd #{userInput}")',                           'CRITICAL'),
        ('Secret Key Base',          'Never hardcode secret_key_base in config/secrets.yml — use Rails credentials or ENV',                  'CRITICAL'),
        ('Deserialization (Marshal)', 'Never Marshal.load untrusted data — prefer JSON.parse with strict schemas',                           'CRITICAL'),
        ('Devise Security',          'Enable paranoid mode; lock after N failed attempts; enforce password complexity',                       'HIGH'),
        ('File Upload (Paperclip/ActiveStorage)', 'Validate content type with Marcel gem; store outside public/; use signed URLs',          'HIGH'),
        ('Brakeman',                 'Run Brakeman static analyser in CI — it catches Rails-specific vulns automatically',                   'HIGH'),
        ('Dependency Audit',         'Run bundle audit in CI — checks Gemfile.lock against ruby-advisory-db',                               'HIGH'),
        ('Insecure Direct Object Reference', 'Use policy objects (Pundit/CanCanCan) — never look up records without scoping to current_user', 'HIGH'),
        ('Timing Attacks',           'Use ActiveSupport::SecurityUtils.secure_compare for constant-time token comparison',                   'HIGH'),
        ('Host Header Injection',    'Set config.hosts in production.rb to restrict allowed Host headers',                                   'MEDIUM'),
        ('Redirect Validation',      'Use only_path: true in redirect_to or validate against an explicit allowlist',                         'MEDIUM'),
        ('Sensitive Log Data',       'Use Rails.logger.silence around auth code; use filter_parameters for passwords/tokens in config',     'MEDIUM'),
    ],

    # ── 8 ─────────────────────────────────────────────────────────────────
    'React / Frontend': [
        ('dangerouslySetInnerHTML',  'Never use dangerouslySetInnerHTML with user data — use textContent / React children instead',           'CRITICAL'),
        ('eval() / new Function()',  'Never evaluate user-supplied strings as code in the browser',                                           'CRITICAL'),
        ('Sensitive Data in State',  'Never store passwords, tokens, SSNs in localStorage — use httpOnly cookies or memory only',            'CRITICAL'),
        ('XSS via href',             'Validate URL scheme before setting href — block javascript: and data: URIs',                           'CRITICAL'),
        ('Third-party Scripts',      'Use Subresource Integrity (SRI) hashes on all external CDN scripts',                                   'HIGH'),
        ('Content Security Policy', 'Set a strict CSP header — avoid unsafe-inline and unsafe-eval in production',                          'HIGH'),
        ('npm Audit',                'Run npm audit --production in CI; use Snyk or Socket.dev to monitor deps',                            'HIGH'),
        ('Environment Variables',   'Never embed API keys in React source — REACT_APP_* vars are bundled into public JS',                   'HIGH'),
        ('CORS + Credentials',       'Never send credentials: "include" to cross-origin endpoints with wildcard CORS',                      'HIGH'),
        ('Clickjacking',             'Ensure backend sets X-Frame-Options: DENY or CSP frame-ancestors \'none\'',                           'HIGH'),
        ('Open Redirect',            'Validate redirect URLs from URL params before calling window.location or <Link to>',                  'MEDIUM'),
        ('Prototype Pollution',      'Audit lodash.merge / Object.assign from user-supplied objects; use lodash ≥ 4.17.21',                 'HIGH'),
        ('JWT in localStorage',      'JWTs in localStorage are accessible to XSS — prefer httpOnly cookies',                               'HIGH'),
        ('postMessage Validation',   'Always validate event.origin and event.data type in window.addEventListener("message")',               'HIGH'),
        ('Bundle Analysis',          'Use webpack-bundle-analyzer to detect accidentally bundled secrets or large vulnerable deps',          'MEDIUM'),
        ('Dependency Confusion',     'Scope internal packages with @company/ prefix; use private registry in .npmrc',                       'HIGH'),
    ],

    # ── 9 ─────────────────────────────────────────────────────────────────
    'Docker / Kubernetes': [
        ('Root Containers',          'Never run containers as root — set USER in Dockerfile; use runAsNonRoot: true in pod spec',             'CRITICAL'),
        ('Privileged Mode',          'Never use --privileged or privileged: true — grants full host access to container',                    'CRITICAL'),
        ('Secrets in ENV / Image',   'Never bake secrets into Dockerfile ENV or image layers — use K8s Secrets or Vault CSI driver',        'CRITICAL'),
        ('Read-Only Filesystem',     'Set readOnlyRootFilesystem: true in securityContext — reduces attack surface post-compromise',         'HIGH'),
        ('Image Scanning',           'Scan images with Trivy or Grype in CI before push — block on CRITICAL CVEs',                         'HIGH'),
        ('Minimal Base Image',       'Use distroless or alpine base images — fewer packages = smaller attack surface',                      'HIGH'),
        ('Network Policies',         'Define K8s NetworkPolicy to restrict pod-to-pod traffic — default deny all ingress/egress',           'HIGH'),
        ('RBAC Least Privilege',     'Avoid ClusterAdmin bindings; use Role/RoleBinding scoped to namespace; audit with kubectl auth can-i', 'CRITICAL'),
        ('Capabilities',             'Drop ALL capabilities; only add required ones (NET_BIND_SERVICE, etc.) explicitly',                   'HIGH'),
        ('Pod Security Standards',   'Use PodSecurity admission with Restricted profile in production namespaces',                          'HIGH'),
        ('Docker Socket Mount',      'Never mount /var/run/docker.sock into containers — equivalent to root on host',                       'CRITICAL'),
        ('Host Path Mounts',         'Avoid hostPath volumes — prefer PersistentVolumeClaims with appropriate StorageClass',                'HIGH'),
        ('Image Pinning',            'Pin images to digest (sha256:...) not tags — tags are mutable and can be overwritten',                'HIGH'),
        ('Admission Controllers',    'Enable OPA/Gatekeeper or Kyverno to enforce security policies at admission time',                    'HIGH'),
        ('Audit Logging',            'Enable K8s API server audit log; ship to SIEM; alert on sensitive API calls (exec, portforward)',     'HIGH'),
        ('Secrets Encryption',       'Enable EncryptionConfiguration for etcd — K8s Secrets are base64-only by default (not encrypted)',   'CRITICAL'),
        ('Supply Chain (SBOM)',      'Generate SBOM with syft; sign images with cosign; verify signatures in admission webhook',            'HIGH'),
    ],

    # ── 10 ────────────────────────────────────────────────────────────────
    'SQL / Database': [
        ('Parameterized Queries',    'Use prepared statements everywhere — never concatenate user input into SQL strings',                    'CRITICAL'),
        ('Least Privilege DB User',  'App DB user should have only SELECT/INSERT/UPDATE on required tables — never SUPERUSER',               'CRITICAL'),
        ('Stored Procedure Injection', 'Stored procs are NOT injection-safe if they build dynamic SQL internally',                           'HIGH'),
        ('Encryption at Rest',       'Enable TDE (Transparent Data Encryption) for SQL Server / Oracle; use encrypted tablespace in PG',    'HIGH'),
        ('Encryption in Transit',    'Force SSL connections: require_ssl=on in postgresql.conf; ssl=ON in MySQL',                           'HIGH'),
        ('Password Hashing in DB',   'Store PBKDF2/bcrypt/Argon2 hashes — never plaintext, MD5, or SHA1 passwords in user tables',         'CRITICAL'),
        ('PII Masking',              'Mask SSN, card numbers in non-prod copies; use dynamic data masking in SQL Server / Oracle',          'HIGH'),
        ('Audit Logging',            'Enable DB audit log (pgaudit, MySQL audit plugin) — capture all privileged queries',                  'HIGH'),
        ('Backup Encryption',        'Encrypt DB backups with AES-256; test restore procedure quarterly',                                   'HIGH'),
        ('SQL Error Exposure',       'Catch and log SQL exceptions server-side — never return raw DB errors to API callers',                'HIGH'),
        ('DROP / TRUNCATE Danger',   'Restrict DROP/TRUNCATE/ALTER privileges to DBA role only; use separate migration user',              'HIGH'),
        ('Connection Pooling Auth',  'Ensure connection pool does not share authenticated sessions across users (PgBouncer in session mode)', 'HIGH'),
        ('NoSQL Operator Injection', 'Validate MongoDB/Elasticsearch query operators from user input — sanitize $where, $gt, etc.',        'CRITICAL'),
        ('Default Credentials',      'Change default SA/root/postgres passwords immediately; disable or rename default accounts',           'CRITICAL'),
        ('Exposed DB Ports',         'DB ports (5432, 3306, 27017, 6379) must NEVER be exposed to public internet',                        'CRITICAL'),
        ('Backup Access Control',    'Restrict access to backup files/buckets to DBA role only — backup = copy of entire DB',              'CRITICAL'),
    ],

    # ── 11 ────────────────────────────────────────────────────────────────
    'REST API Design': [
        ('Authentication on All Endpoints', 'Every endpoint must require authentication unless explicitly public — audit route list',         'CRITICAL'),
        ('Authorization (BOLA)',     'Always scope queries to authenticated user: WHERE user_id=:current_user — never trust ID from URL',    'CRITICAL'),
        ('Mass Assignment',          'Whitelist accepted fields in request body — never bind raw body to DB model',                          'HIGH'),
        ('Input Validation',         'Validate schema, type, length, and format of every field — use JSON Schema or Pydantic',              'HIGH'),
        ('HTTPS Only',               'Reject HTTP requests; enforce HSTS with includeSubDomains; min-age 31536000',                        'CRITICAL'),
        ('Rate Limiting',            'Apply per-IP and per-user rate limits on all endpoints, especially auth and data-export routes',       'HIGH'),
        ('JWT Security',             'Short expiry (15-60 min); RS256 for multi-service; validate iss, aud, exp claims',                   'CRITICAL'),
        ('API Key Rotation',         'Support key rotation without downtime; detect and alert on leaked keys (GitGuardian, TruffleHog)',    'HIGH'),
        ('Sensitive Data in URLs',   'Never put tokens, passwords, or PII in URL query strings — they appear in server logs',              'HIGH'),
        ('CORS Policy',              'Allowlist specific origins; never * with credentials; pre-flight caching limit',                     'HIGH'),
        ('Error Messages',           'Return generic 401/403/404 — never leak user existence, internal paths, or stack traces',            'HIGH'),
        ('Versioning & Deprecation', 'Maintain API versions; formally deprecate old endpoints; remove them after sunset period',           'MEDIUM'),
        ('GraphQL Depth Limiting',   'Set max query depth and complexity; disable introspection in production',                            'HIGH'),
        ('Pagination + Limits',      'Enforce max page size (e.g. 100) on list endpoints — unbounded queries can dump entire DB',          'HIGH'),
        ('Content-Type Enforcement', 'Validate Content-Type header; reject unexpected formats to prevent parser confusion attacks',        'MEDIUM'),
        ('Idempotency Keys',         'Use idempotency keys on payment/mutation endpoints to prevent double processing on retry',           'MEDIUM'),
        ('Audit Logging',            'Log every mutating API call with user, IP, timestamp, and affected resource ID',                     'HIGH'),
        ('OpenAPI / Contract Testing', 'Maintain OpenAPI spec; use Dredd or Schemathesis for contract testing in CI',                     'MEDIUM'),
    ],

    # ── 12 ────────────────────────────────────────────────────────────────
    'Infrastructure / IaC': [
        ('Hardcoded Secrets',        'Grep Terraform/CloudFormation/Helm for passwords, keys, tokens — use secrets manager references',      'CRITICAL'),
        ('Overly Permissive IAM',    'Avoid Action: "*" Resource: "*" — use least privilege; run IAM Access Analyzer',                      'CRITICAL'),
        ('S3 Public Access',         'Set aws_s3_bucket_public_access_block for ALL buckets — audit with AWS Config rule',                  'CRITICAL'),
        ('Security Groups 0.0.0.0/0','Reject unrestricted ingress on 22, 3306, 5432, 27017, 3389, 6379 — use bastion or SSM',             'CRITICAL'),
        ('Encryption at Rest',       'Set encrypted=true on EBS, RDS, DynamoDB, S3 (SSE-KMS) — CMK preferred over AWS-managed key',       'HIGH'),
        ('Encryption in Transit',    'Force TLS 1.2+ on ALB, CloudFront, RDS, ElastiCache — reject older protocols',                      'HIGH'),
        ('Logging Enabled',          'Enable CloudTrail (all regions, all mgmt events), VPC Flow Logs, S3 Access Logs',                   'HIGH'),
        ('Default VPC',              'Never deploy workloads into default VPC — create dedicated VPCs with private subnets',               'HIGH'),
        ('MFA Delete on S3',         'Enable MFA Delete on buckets with sensitive/audit data',                                            'HIGH'),
        ('Deletion Protection',      'rds: deletion_protection=true; DynamoDB: deletion_protection_enabled=true in prod',                 'MEDIUM'),
        ('IMDSv2 Only (EC2)',         'Set http_tokens=required on all EC2 instances to prevent SSRF → metadata credential theft',        'CRITICAL'),
        ('Public RDS',               'publicly_accessible=false on all RDS instances — access only via VPC',                             'CRITICAL'),
        ('Terraform State Security', 'Store .tfstate in encrypted S3 + DynamoDB lock table — never commit state to git',                 'CRITICAL'),
        ('Drift Detection',          'Run terraform plan / CloudFormation drift detection in CI — alert on unexpected changes',           'HIGH'),
        ('Tfsec / Checkov',          'Run tfsec or Checkov in CI pipeline — auto-detect IaC misconfigurations',                         'HIGH'),
        ('Tag Enforcement',          'Enforce owner, env, data-classification tags on all resources via SCPs or Terraform validation',  'MEDIUM'),
        ('GuardDuty / Defender',     'Enable AWS GuardDuty or Azure Defender on all accounts/subscriptions',                            'HIGH'),
        ('Service Control Policies', 'Use AWS SCPs or Azure Policy to deny root usage, unapproved regions, and risky services',         'HIGH'),
    ],
}


@code_review_bp.route('/code-review', methods=['GET', 'POST'])
def code_review():
    selected_lang = (request.form.get('lang', list(CODE_REVIEW.keys())[0])
                     if request.method == 'POST'
                     else list(CODE_REVIEW.keys())[0])
    checklist = CODE_REVIEW.get(selected_lang, [])

    # Count by severity for the summary bar
    counts = {
        'CRITICAL': sum(1 for _, _, s in checklist if s == 'CRITICAL'),
        'HIGH':     sum(1 for _, _, s in checklist if s == 'HIGH'),
        'MEDIUM':   sum(1 for _, _, s in checklist if s == 'MEDIUM'),
    }

    return render_template('secure/code_review.html',
                           languages=list(CODE_REVIEW.keys()),
                           checklist=checklist,
                           selected_lang=selected_lang,
                           counts=counts)
