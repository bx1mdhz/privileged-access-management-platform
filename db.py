"""SQLite storage for the Privileged Access Management Platform.

Offline governance/audit tool for your own organisation. It records
privileged-account *metadata*, access requests, just-in-time sessions,
rotation history and session-recording metadata.

IMPORTANT: it never stores a real secret. There is no password column
anywhere in this schema. An account keeps only a vault *reference*
(where the secret lives in your real vault) and an optional secret
*fingerprint* (a hash prefix used to detect change). It never connects
to a target system and never grants real access.
"""
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = os.environ.get(
    "PAM_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "pam.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL DEFAULT 'server',
    hostname TEXT DEFAULT '',
    environment TEXT NOT NULL DEFAULT 'production',
    criticality TEXT NOT NULL DEFAULT 'medium',
    owner TEXT DEFAULT '',
    location TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    mfa_required INTEGER NOT NULL DEFAULT 1,
    approval_required INTEGER NOT NULL DEFAULT 1,
    max_session_minutes INTEGER NOT NULL DEFAULT 240,
    rotation_max_age_days INTEGER NOT NULL DEFAULT 90,
    dormant_days INTEGER NOT NULL DEFAULT 90,
    allow_shared INTEGER NOT NULL DEFAULT 0,
    recording_required INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS privileged_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    policy_id INTEGER REFERENCES access_policies(id) ON DELETE SET NULL,
    account_type TEXT NOT NULL DEFAULT 'local_admin',
    owner TEXT DEFAULT '',
    custodian TEXT DEFAULT '',
    vault_reference TEXT DEFAULT '',
    secret_fingerprint TEXT DEFAULT '',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    shared INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    rotation_interval_days INTEGER NOT NULL DEFAULT 90,
    last_rotated_date TEXT DEFAULT '',
    last_used_date TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(target_id, username)
);
CREATE TABLE IF NOT EXISTS access_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL
        REFERENCES privileged_accounts(id) ON DELETE CASCADE,
    requester TEXT NOT NULL,
    request_type TEXT NOT NULL DEFAULT 'standard',
    reason TEXT NOT NULL,
    ticket_ref TEXT DEFAULT '',
    requested_minutes INTEGER NOT NULL DEFAULT 60,
    status TEXT NOT NULL DEFAULT 'pending',
    approver TEXT DEFAULT '',
    decision_note TEXT DEFAULT '',
    requested_at TEXT NOT NULL,
    decided_at TEXT DEFAULT '',
    expires_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER REFERENCES access_requests(id) ON DELETE SET NULL,
    account_id INTEGER NOT NULL
        REFERENCES privileged_accounts(id) ON DELETE CASCADE,
    user_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    started_at TEXT NOT NULL,
    planned_end_at TEXT DEFAULT '',
    ended_at TEXT DEFAULT '',
    duration_minutes REAL,
    overrun INTEGER NOT NULL DEFAULT 0,
    recording_required INTEGER NOT NULL DEFAULT 1,
    source_ip TEXT DEFAULT '',
    notes TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rotation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL
        REFERENCES privileged_accounts(id) ON DELETE CASCADE,
    rotation_date TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'automatic',
    status TEXT NOT NULL DEFAULT 'success',
    verified INTEGER NOT NULL DEFAULT 0,
    performed_by TEXT DEFAULT '',
    new_fingerprint TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS session_recordings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    storage_reference TEXT NOT NULL,
    checksum_fingerprint TEXT DEFAULT '',
    size_mb REAL NOT NULL DEFAULT 0,
    review_status TEXT NOT NULL DEFAULT 'pending',
    reviewed_by TEXT DEFAULT '',
    reviewed_at TEXT DEFAULT '',
    review_note TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remediation_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER REFERENCES privileged_accounts(id)
        ON DELETE CASCADE,
    check_code TEXT DEFAULT '',
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT DEFAULT '',
    due_date TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
"""

TABLES = ("remediation_tasks", "session_recordings", "rotation_events",
          "sessions", "access_requests", "privileged_accounts",
          "access_policies", "targets", "audit_log")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db(path=None):
    conn = sqlite3.connect(path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def audit(conn, action, detail=""):
    conn.execute("INSERT INTO audit_log(ts, action, detail) VALUES (?,?,?)",
                 (now_iso(), action, detail))
    conn.commit()


def recent_audit(conn, limit=50):
    return conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,)).fetchall()


def clear_all(conn):
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")
    conn.commit()


def table_counts(conn):
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in TABLES}
