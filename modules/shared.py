"""
modules/shared.py
Shared database path constants and utility used by both apps.
"""
import os

VULN_DB_PATH   = os.path.join(os.path.dirname(__file__), '..', 'vulnlab.db')
SECURE_DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'vulnlab_secure.db')
