"""Access policies, per-account policy checks and risk scoring."""
from datetime import date, timedelta

import catalog
import db as dbmod

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

# check_code -> (severity, title, remediation hint)
CHECKS = {
    "mfa_missing": ("critical", "MFA not enabled",
                    "Enrol the account in MFA before next use."),
    "approval_not_required": ("high", "No approval required by policy",
                              "Require approval for privileged checkout."),
    "session_too_long": ("medium", "Maximum session length too long",
                         "Cap just-in-time sessions at 4 hours or less."),
    "rotation_overdue": ("high", "Password rotation overdue",
                         "Rotate the secret in the vault and verify it."),
    "rotation_never": ("high", "No rotation date recorded",
                       "Rotate now and record the rotation."),
    "dormant_account": ("high", "Dormant privileged account",
                        "Disable it or confirm a real business need."),
    "shared_account": ("high", "Shared privileged account",
                       "Replace with named individual accounts."),
    "no_owner": ("medium", "No accountable owner",
                 "Assign a named owner for this account."),
    "no_custodian": ("low", "No custodian recorded",
                     "Record who holds/custodies the credential."),
    "no_vault_reference": ("high", "Secret not referenced in a vault",
                           "Move the secret into the vault; keep only "
                           "the reference here."),
    "recording_not_required": ("medium", "Session recording not required",
                               "Require recording for privileged sessions."),
    "disabled_target_active_account": (
        "medium", "Active account on a retired target",
        "Retire or disable the account with its target."),
    "break_glass_used_recently": (
        "medium", "Break-glass account used recently",
        "Review the emergency use and rotate the secret after it."),
    "service_interactive": (
        "medium", "Service account looks interactive/shared",
        "Make service accounts non-interactive and uniquely owned."),
}


def create_policy(conn, name, description="", mfa_required=True,
                  approval_required=True, max_session_minutes=240,
                  rotation_max_age_days=90, dormant_days=90,
                  allow_shared=False, recording_required=True,
                  is_default=False):
    name = (name or "").strip()
    if not name:
        raise ValueError("policy name is required")
    max_session_minutes = int(max_session_minutes)
    rotation_max_age_days = int(rotation_max_age_days)
    dormant_days = int(dormant_days)
    if max_session_minutes <= 0:
        raise ValueError("max_session_minutes must be positive")
    if rotation_max_age_days <= 0 or dormant_days <= 0:
        raise ValueError("rotation/dormant days must be positive")
    now = dbmod.now_iso()
    if is_default:
        conn.execute("UPDATE access_policies SET is_default=0")
    try:
        cur = conn.execute(
            "INSERT INTO access_policies(name,description,mfa_required,"
            "approval_required,max_session_minutes,rotation_max_age_days,"
            "dormant_days,allow_shared,recording_required,is_default,"
            "created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, description.strip(), int(bool(mfa_required)),
             int(bool(approval_required)), max_session_minutes,
             rotation_max_age_days, dormant_days, int(bool(allow_shared)),
             int(bool(recording_required)), int(bool(is_default)), now, now))
    except Exception as exc:
        raise ValueError(f"policy '{name}' already exists") from exc
    conn.commit()
    dbmod.audit(conn, "policy_created", name)
    return cur.lastrowid


def get_policy(conn, policy_id):
    return conn.execute("SELECT * FROM access_policies WHERE id=?",
                        (policy_id,)).fetchone()


def list_policies(conn):
    return conn.execute(
        "SELECT * FROM access_policies ORDER BY is_default DESC, name"
    ).fetchall()


def default_policy(conn):
    return conn.execute(
        "SELECT * FROM access_policies ORDER BY is_default DESC, id "
        "LIMIT 1").fetchone()


def policy_for_account(conn, account):
    """The account's own policy, else the default policy, else None."""
    if account["policy_id"]:
        policy = get_policy(conn, account["policy_id"])
        if policy is not None:
            return policy
    return default_policy(conn)


def update_policy(conn, policy_id, **fields):
    if get_policy(conn, policy_id) is None:
        raise ValueError("policy not found")
    allowed = {"description", "mfa_required", "approval_required",
               "max_session_minutes", "rotation_max_age_days",
               "dormant_days", "allow_shared", "recording_required",
               "is_default"}
    unknown = set(fields) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(unknown))}")
    for key in ("max_session_minutes", "rotation_max_age_days",
                "dormant_days"):
        if key in fields:
            fields[key] = int(fields[key])
            if fields[key] <= 0:
                raise ValueError(f"{key} must be positive")
    for flag in ("mfa_required", "approval_required", "allow_shared",
                 "recording_required", "is_default"):
        if flag in fields:
            fields[flag] = int(bool(fields[flag]))
    if fields.get("is_default"):
        conn.execute("UPDATE access_policies SET is_default=0")
    if not fields:
        return
    sets = ", ".join(f"{k}=?" for k in fields)
    conn.execute(
        f"UPDATE access_policies SET {sets}, updated_at=? WHERE id=?",
        (*fields.values(), dbmod.now_iso(), policy_id))
    conn.commit()
    dbmod.audit(conn, "policy_updated", str(policy_id))


def _finding(code, account, detail):
    severity, title, hint = CHECKS[code]
    return {"code": code, "severity": severity, "title": title,
            "detail": detail, "hint": hint,
            "account_id": account["id"], "username": account["username"],
            "target_name": account["target_name"]}


def check_account(conn, account, today):
    """All policy findings for one account (active accounts only get the
    full set; retired/disabled accounts are checked lightly)."""
    policy = policy_for_account(conn, account)
    findings = []
    if account["status"] in ("retired", "disabled"):
        return findings
    if policy is not None:
        if policy["mfa_required"] and not account["mfa_enabled"]:
            findings.append(_finding(
                "mfa_missing", account,
                f"Policy '{policy['name']}' requires MFA."))
        if not policy["approval_required"]:
            findings.append(_finding(
                "approval_not_required", account,
                f"Policy '{policy['name']}' allows checkout with no "
                "approval."))
        if policy["max_session_minutes"] > 240:
            findings.append(_finding(
                "session_too_long", account,
                f"Policy allows {policy['max_session_minutes']} minute "
                "sessions (over 4 hours)."))
        if not policy["recording_required"]:
            findings.append(_finding(
                "recording_not_required", account,
                f"Policy '{policy['name']}' does not require recording."))
        if account["shared"] and not policy["allow_shared"]:
            findings.append(_finding(
                "shared_account", account,
                "Shared account, but the policy forbids sharing."))
    elif account["shared"]:
        findings.append(_finding("shared_account", account,
                                 "Shared privileged account."))
    # Rotation: stricter of the account interval and the policy maximum.
    limit = account["rotation_interval_days"]
    if policy is not None:
        limit = min(limit, policy["rotation_max_age_days"])
    age = catalog.account_age_days(account, today)
    if age is None:
        findings.append(_finding("rotation_never", account,
                                 "No last-rotated date is recorded."))
    elif age > limit:
        findings.append(_finding(
            "rotation_overdue", account,
            f"Secret is {age} days old; limit is {limit} days "
            f"({age - limit} days overdue)."))
    # Dormancy.
    dormant_limit = policy["dormant_days"] if policy else 90
    unused = catalog.days_since_used(account, today)
    if unused is None:
        created = account["created_at"][:10]
        try:
            age_days = (date.fromisoformat(today)
                        - date.fromisoformat(created)).days
        except ValueError:
            age_days = 0
        if age_days > dormant_limit:
            findings.append(_finding(
                "dormant_account", account,
                f"Never used since it was recorded {age_days} days ago."))
    elif unused > dormant_limit:
        findings.append(_finding(
            "dormant_account", account,
            f"Not used for {unused} days (limit {dormant_limit})."))
    if not account["owner"]:
        findings.append(_finding("no_owner", account,
                                 "Nobody is accountable for this account."))
    if not account["custodian"]:
        findings.append(_finding("no_custodian", account,
                                 "No custodian is recorded."))
    if not account["vault_reference"]:
        findings.append(_finding(
            "no_vault_reference", account,
            "No vault reference — the secret may live outside the vault."))
    if account["target_status"] == "retired":
        findings.append(_finding(
            "disabled_target_active_account", account,
            f"Target '{account['target_name']}' is retired."))
    if account["account_type"] == "break_glass" and unused is not None \
            and unused <= 30:
        findings.append(_finding(
            "break_glass_used_recently", account,
            f"Break-glass account used {unused} days ago."))
    if account["account_type"] == "service" and account["shared"]:
        findings.append(_finding(
            "service_interactive", account,
            "Service account is marked shared."))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: order[f["severity"]])
    return findings


def risk_score(conn, account, today, findings=None):
    """0-100 risk: privilege + target criticality + findings, capped."""
    if findings is None:
        findings = check_account(conn, account, today)
    score = catalog.PRIVILEGE_WEIGHT.get(account["account_type"], 10)
    score += catalog.CRITICALITY_WEIGHT.get(
        account["target_criticality"], 10)
    if account["target_environment"] == "production":
        score += 5
    score += sum(SEVERITY_POINTS[f["severity"]] for f in findings)
    if account["status"] in ("disabled", "retired"):
        score = min(score, 15)
    return max(0, min(100, score))


def risk_band(score):
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def account_assessment(conn, account, today):
    findings = check_account(conn, account, today)
    score = risk_score(conn, account, today, findings)
    return {"account": account, "findings": findings, "risk": score,
            "band": risk_band(score),
            "rotation_age": catalog.account_age_days(account, today),
            "days_unused": catalog.days_since_used(account, today)}


def all_assessments(conn, today, active_only=True):
    accounts = catalog.list_accounts(conn)
    if active_only:
        accounts = [a for a in accounts if a["status"] == "active"]
    result = [account_assessment(conn, a, today) for a in accounts]
    result.sort(key=lambda x: -x["risk"])
    return result


def next_rotation_due(account):
    if not account["last_rotated_date"]:
        return ""
    due = date.fromisoformat(account["last_rotated_date"]) + timedelta(
        days=account["rotation_interval_days"])
    return due.isoformat()
