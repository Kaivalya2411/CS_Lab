"""
database/db_secure.py
─────────────────────────────────────────────────────────────────────────────
Database manager for the SECURE application (port 5001).

Security controls applied here:
  ✓ Passwords hashed with PBKDF2-HMAC-SHA256 (260,000 iterations + random salt)
  ✓ No SSN or credit card columns — PII minimisation
  ✓ Audit log table for all security-relevant events
  ✓ DB file not accessible via any HTTP route
  ✓ All queries in blueprints use parameterized statements (no f-string SQL)
─────────────────────────────────────────────────────────────────────────────
"""
import sqlite3
import os
import hashlib
import secrets

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH   = os.path.join(_BASE_DIR, "vulnlab_secure.db")


def get_connection() -> sqlite3.Connection:
    """Return a connection with row_factory set to sqlite3.Row."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(plain: str) -> str:
    """
    Hash a password using PBKDF2-HMAC-SHA256.
    Returns: "<salt>:<iterations>:<hex_digest>"
    """
    salt = secrets.token_hex(16)
    iterations = 260_000
    key = hashlib.pbkdf2_hmac(
        'sha256', plain.encode(), salt.encode(), iterations
    ).hex()
    return f"{salt}:{iterations}:{key}"


def init() -> None:
    """
    Create tables and seed secure initial data.
    Called once at startup from secure_app.py.
    Safe to call multiple times — uses INSERT OR IGNORE / conditional inserts.
    """
    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    # ── Users ─────────────────────────────────────────────────────────────
    # SECURE: no SSN/credit_card columns — PII minimisation
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY,
            username TEXT    UNIQUE NOT NULL,
            password TEXT    NOT NULL,         -- PBKDF2 hash
            email    TEXT,
            role     TEXT    DEFAULT 'user'
        )
    """)

    # ── Notes ─────────────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id         INTEGER PRIMARY KEY,
            user_id    INTEGER,
            title      TEXT,
            content    TEXT,
            is_private INTEGER DEFAULT 1
        )
    """)

    # ── Audit log ─────────────────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id        INTEGER  PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip        TEXT,
            action    TEXT,
            detail    TEXT
        )
    """)

    # ── Seed users (PBKDF2-hashed passwords) ──────────────────────────────
    seed_users = [
        (1, 'admin', 'Admin$ecure!99', 'admin@lab.com', 'admin'),
        (2, 'alice', 'Alice$ecure!77', 'alice@lab.com', 'user'),
        (3, 'bob',   'Bob$ecure!55',   'bob@lab.com',   'user'),
    ]
    for uid, username, plain_pw, email, role in seed_users:
        existing = c.execute("SELECT id FROM users WHERE id=?", (uid,)).fetchone()
        if not existing:
            hashed = hash_password(plain_pw)
            c.execute(
                "INSERT INTO users (id, username, password, email, role) VALUES (?,?,?,?,?)",
                (uid, username, hashed, email, role)
            )

    # ── Seed notes ────────────────────────────────────────────────────────
    notes = [
        (1, 1, 'Admin Note',  'Secure admin note — only visible to admin', 1),
        (2, 2, 'Alice Note',  'Alice private note',                         1),
        (3, 1, 'Public Note', 'Welcome to the secure lab!',                 0),
    ]
    c.executemany(
        "INSERT OR IGNORE INTO notes (id, user_id, title, content, is_private) VALUES (?,?,?,?,?)",
        notes
    )

    conn.commit()
    conn.close()
    print(f"[SecureDB] Initialized: {DB_PATH}")
