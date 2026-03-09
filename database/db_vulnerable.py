"""
database/db_vulnerable.py
─────────────────────────────────────────────────────────────────────────────
Database manager for the VULNERABLE application (port 5000).

Responsibilities:
  - Locate and create vulnlab.db
  - Seed intentionally insecure data (plain-text passwords, SSN, credit cards)
  - Provide get_connection() helper used by all vulnerable blueprints

Intentional weaknesses (for education):
  !! Passwords stored in plain text
  !! SSN and credit card numbers in the users table
  !! No encryption at rest
  !! DB accessible via /backup route (no auth)
─────────────────────────────────────────────────────────────────────────────
"""
import sqlite3
import os

# Resolve DB path relative to this file → vulnlab/vulnlab.db
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH   = os.path.join(_BASE_DIR, "vulnlab.db")


def get_connection() -> sqlite3.Connection:
    """Return a connection with row_factory set to sqlite3.Row."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init() -> None:
    """
    Create tables and seed initial data.
    Called once at app startup from vulnerable_app.py.
    Safe to call multiple times — uses INSERT OR IGNORE.
    """
    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    # ── Users ─────────────────────────────────────────────────────────────
    # VULNERABILITY: plain-text passwords, SSN, credit card columns
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY,
            username    TEXT    NOT NULL,
            password    TEXT    NOT NULL,     -- !! plain text
            email       TEXT,
            role        TEXT    DEFAULT 'user',
            ssn         TEXT,                 -- !! PII stored unencrypted
            credit_card TEXT                  -- !! PII stored unencrypted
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

    # ── Seed users (plain-text passwords) ─────────────────────────────────
    # VULNERABILITY: passwords stored as-is, no hashing, no salting
    users = [
        (1, 'admin',   'admin123',  'admin@lab.com',   'admin', '123-45-6789', '4111111111111111'),
        (2, 'alice',   'password1', 'alice@lab.com',   'user',  '987-65-4321', '4222222222222222'),
        (3, 'bob',     'bob123',    'bob@lab.com',     'user',  '111-22-3333', '4333333333333333'),
        (4, 'charlie', 'letmein',   'charlie@lab.com', 'user',  '444-55-6666', '4444444444444444'),
    ]
    c.executemany(
        "INSERT OR IGNORE INTO users "
        "(id, username, password, email, role, ssn, credit_card) VALUES (?,?,?,?,?,?,?)",
        users
    )

    # ── Seed notes ────────────────────────────────────────────────────────
    notes = [
        (1, 1, 'Admin Secret',    'The server backup password is: Adm!nB@ckup2024', 1),
        (2, 2, 'Alice Note',      'My personal diary entry - private thoughts',      1),
        (3, 3, 'Bob Note',        "Bob's confidential project notes",                1),
        (4, 1, 'Public Bulletin', 'Welcome to the security lab!',                    0),
    ]
    c.executemany(
        "INSERT OR IGNORE INTO notes (id, user_id, title, content, is_private) VALUES (?,?,?,?,?)",
        notes
    )

    conn.commit()
    conn.close()
    print(f"[VulnDB] Initialized: {DB_PATH}")
