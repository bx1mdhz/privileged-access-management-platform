"""Targets and privileged-account vault inventory (metadata only).

No real secret is ever accepted or stored here: an account records a
vault reference and an optional hex fingerprint only.
"""
import re
from datetime import date

import db as dbmod

TARGET_TYPES = ("server", "domain_controller", "database", "network_device",
                "cloud_account", "application", "workstation", "hypervisor",
                "security_appliance", "other")
ENVIRONMENTS = ("production", "staging", "development", "test", "dr")
CRITICALITIES = ("critical", "high", "medium", "low")
TARGET_STATUSES = ("active", "maintenance", "retired")
ACCOUNT_TYPES = ("domain_admin", "local_admin", "root", "service",
                 "database_admin", "network_admin", "cloud_admin",
                 "application_admin", "break_glass", "other")
ACCOUNT_STATUSES = ("active", "disabled", "retired", "locked")

# Relative privilege weight per account type, used by risk scoring.
PRIVILEGE_WEIGHT = {
    "domain_admin": 20, "break_glass": 19, "cloud_admin": 18, "root": 17,
    "database_admin": 15, "network_admin": 14, "local_admin": 12,
    "application_admin": 10, "service": 8, "other": 7,
}
CRITICALITY_WEIGHT = {"critical": 15, "high": 11, "medium": 6, "low": 2}

_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")
# Things that must never be typed into a reference field.
_SECRET_HINTS = ("password=", "passwd=", "pwd=", "secret=", "token=",
                 "private key", "-----begin")


def _require(value, allowed, label):
    if value not in allowed:
        raise ValueError(f"{label} must be one of {', '.join(allowed)}")
    return value


def validate_fingerprint(value, label="secret fingerprint"):
    value = (value or "").strip()
    if value and not _FINGERPRINT_RE.match(value):
        raise ValueError(
            f"{label} must be 8-64 hex characters (a hash prefix), "
            "never the real secret")
    return value.lower()


def validate_reference(value, label="vault reference"):
    value = (value or "").strip()
    low = value.lower()
    if any(hint in low for hint in _SECRET_HINTS):
        raise ValueError(
            f"{label} looks like it contains a real secret; store only "
            "a reference such as vault://prod/server/admin")
    if " " in value:
        raise ValueError(f"{label} must not contain spaces")
    return value


def _valid_date(value, label):
    value = (value or "").strip()
    if value:
        try:
            date.fromisoformat(value)
        except ValueError:
            raise ValueError(f"{label} must be YYYY-MM-DD") from None
    return value


# --- targets ---------------------------------------------------------------

def create_target(conn, name, target_type="server", hostname="",
                  environment="production", criticality="medium", owner="",
                  location="", status="active", notes=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("target name is required")
    _require(target_type, TARGET_TYPES, "target_type")
    _require(environment, ENVIRONMENTS, "environment")
    _require(criticality, CRITICALITIES, "criticality")
    _require(status, TARGET_STATUSES, "status")
    now = dbmod.now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO targets(name,target_type,hostname,environment,"
            "criticality,owner,location,status,notes,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (name, target_type, hostname.strip(), environment, criticality,
             owner.strip(), location.strip(), status, notes.strip(), now, now))
    except Exception as exc:
        raise ValueError(f"target '{name}' already exists") from exc
    conn.commit()
    dbmod.audit(conn, "target_created", name)
    return cur.lastrowid


def get_target(conn, target_id):
    return conn.execute("SELECT * FROM targets WHERE id=?",
                        (target_id,)).fetchone()


def list_targets(conn, search="", criticality="", status="",
                 environment=""):
    sql = "SELECT * FROM targets WHERE 1=1"
    args = []
    if search:
        sql += " AND (name LIKE ? OR hostname LIKE ? OR owner LIKE ?)"
        args += [f"%{search}%"] * 3
    for col, val in (("criticality", criticality), ("status", status),
                     ("environment", environment)):
        if val:
            sql += f" AND {col}=?"
            args.append(val)
    sql += " ORDER BY CASE criticality WHEN 'critical' THEN 0 WHEN 'high' "
    sql += "THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, name"
    return conn.execute(sql, args).fetchall()


def update_target_status(conn, target_id, status):
    _require(status, TARGET_STATUSES, "status")
    if get_target(conn, target_id) is None:
        raise ValueError("target not found")
    conn.execute("UPDATE targets SET status=?, updated_at=? WHERE id=?",
                 (status, dbmod.now_iso(), target_id))
    conn.commit()
    dbmod.audit(conn, "target_status", f"{target_id} -> {status}")


def target_account_counts(conn):
    rows = conn.execute(
        "SELECT target_id, COUNT(*) n FROM privileged_accounts "
        "GROUP BY target_id").fetchall()
    return {r["target_id"]: r["n"] for r in rows}


# --- privileged accounts ---------------------------------------------------

def create_account(conn, username, target_id, account_type="local_admin",
                   policy_id=None, owner="", custodian="",
                   vault_reference="", secret_fingerprint="",
                   mfa_enabled=False, shared=False, status="active",
                   rotation_interval_days=90, last_rotated_date="",
                   last_used_date="", notes=""):
    username = (username or "").strip()
    if not username:
        raise ValueError("username is required")
    if " " in username:
        raise ValueError("username must not contain spaces")
    _require(account_type, ACCOUNT_TYPES, "account_type")
    _require(status, ACCOUNT_STATUSES, "status")
    if get_target(conn, target_id) is None:
        raise ValueError("target not found")
    if policy_id is not None and conn.execute(
            "SELECT 1 FROM access_policies WHERE id=?",
            (policy_id,)).fetchone() is None:
        raise ValueError("policy not found")
    interval = int(rotation_interval_days)
    if interval <= 0:
        raise ValueError("rotation_interval_days must be positive")
    vault_reference = validate_reference(vault_reference)
    secret_fingerprint = validate_fingerprint(secret_fingerprint)
    last_rotated_date = _valid_date(last_rotated_date, "last_rotated_date")
    last_used_date = _valid_date(last_used_date, "last_used_date")
    now = dbmod.now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO privileged_accounts(username,target_id,policy_id,"
            "account_type,owner,custodian,vault_reference,"
            "secret_fingerprint,mfa_enabled,shared,status,"
            "rotation_interval_days,last_rotated_date,last_used_date,notes,"
            "created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (username, target_id, policy_id, account_type, owner.strip(),
             custodian.strip(), vault_reference, secret_fingerprint,
             int(bool(mfa_enabled)), int(bool(shared)), status, interval,
             last_rotated_date, last_used_date, notes.strip(), now, now))
    except Exception as exc:
        raise ValueError(
            f"account '{username}' already exists on this target") from exc
    conn.commit()
    dbmod.audit(conn, "account_created", f"{username} on target {target_id}")
    return cur.lastrowid


ACCOUNT_SELECT = (
    "SELECT a.*, t.name AS target_name, t.criticality AS target_criticality,"
    " t.environment AS target_environment, t.status AS target_status,"
    " p.name AS policy_name FROM privileged_accounts a "
    "JOIN targets t ON t.id=a.target_id "
    "LEFT JOIN access_policies p ON p.id=a.policy_id ")


def get_account(conn, account_id):
    return conn.execute(ACCOUNT_SELECT + "WHERE a.id=?",
                        (account_id,)).fetchone()


def list_accounts(conn, search="", account_type="", status="", target_id=None,
                  shared_only=False, mfa_missing_only=False):
    sql = ACCOUNT_SELECT + "WHERE 1=1"
    args = []
    if search:
        sql += (" AND (a.username LIKE ? OR a.owner LIKE ? "
                "OR t.name LIKE ? OR a.vault_reference LIKE ?)")
        args += [f"%{search}%"] * 4
    if account_type:
        sql += " AND a.account_type=?"
        args.append(account_type)
    if status:
        sql += " AND a.status=?"
        args.append(status)
    if target_id:
        sql += " AND a.target_id=?"
        args.append(target_id)
    if shared_only:
        sql += " AND a.shared=1"
    if mfa_missing_only:
        sql += " AND a.mfa_enabled=0"
    sql += " ORDER BY t.name, a.username"
    return conn.execute(sql, args).fetchall()


def update_account(conn, account_id, **fields):
    account = get_account(conn, account_id)
    if account is None:
        raise ValueError("account not found")
    allowed = {"owner", "custodian", "vault_reference",
               "secret_fingerprint", "mfa_enabled", "shared", "status",
               "policy_id", "rotation_interval_days", "last_used_date",
               "notes", "account_type"}
    unknown = set(fields) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(unknown))}")
    if "status" in fields:
        _require(fields["status"], ACCOUNT_STATUSES, "status")
    if "account_type" in fields:
        _require(fields["account_type"], ACCOUNT_TYPES, "account_type")
    if "vault_reference" in fields:
        fields["vault_reference"] = validate_reference(
            fields["vault_reference"])
    if "secret_fingerprint" in fields:
        fields["secret_fingerprint"] = validate_fingerprint(
            fields["secret_fingerprint"])
    if "last_used_date" in fields:
        fields["last_used_date"] = _valid_date(fields["last_used_date"],
                                               "last_used_date")
    if "rotation_interval_days" in fields:
        fields["rotation_interval_days"] = int(
            fields["rotation_interval_days"])
        if fields["rotation_interval_days"] <= 0:
            raise ValueError("rotation_interval_days must be positive")
    for flag in ("mfa_enabled", "shared"):
        if flag in fields:
            fields[flag] = int(bool(fields[flag]))
    if not fields:
        return
    sets = ", ".join(f"{k}=?" for k in fields)
    conn.execute(
        f"UPDATE privileged_accounts SET {sets}, updated_at=? WHERE id=?",
        (*fields.values(), dbmod.now_iso(), account_id))
    conn.commit()
    dbmod.audit(conn, "account_updated",
                f"{account['username']}: {', '.join(sorted(fields))}")


def account_age_days(account, today):
    """Days since last rotation, or None if never rotated/recorded."""
    if not account["last_rotated_date"]:
        return None
    return (date.fromisoformat(today)
            - date.fromisoformat(account["last_rotated_date"])).days


def days_since_used(account, today):
    if not account["last_used_date"]:
        return None
    return (date.fromisoformat(today)
            - date.fromisoformat(account["last_used_date"])).days
