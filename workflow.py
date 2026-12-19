"""Access requests, approvals, just-in-time sessions, rotation events,
session-recording metadata/review and remediation tasks.

This records the workflow; it never grants real access to anything.
"""
from datetime import date, datetime, timedelta

import catalog
import db as dbmod
import policies as polmod

REQUEST_TYPES = ("standard", "break_glass", "emergency", "vendor")
REQUEST_STATUSES = ("pending", "approved", "rejected", "expired",
                    "cancelled", "used")
SESSION_STATUSES = ("active", "ended", "expired", "terminated")
ROTATION_METHODS = ("automatic", "manual", "break_glass_reset")
ROTATION_STATUSES = ("success", "failed")
REVIEW_STATUSES = ("pending", "approved", "flagged")
TASK_STATUSES = ("open", "in_progress", "done", "accepted_risk")
APPROVAL_VALID_HOURS = 24


def _parse_dt(value, label):
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(
            f"{label} must be ISO format, e.g. 2026-12-19T09:00:00"
        ) from None


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


# --- access requests -------------------------------------------------------

def create_request(conn, account_id, requester, reason,
                   requested_minutes=60, request_type="standard",
                   ticket_ref="", requested_at=None):
    account = catalog.get_account(conn, account_id)
    if account is None:
        raise ValueError("account not found")
    if account["status"] != "active":
        raise ValueError(f"account is {account['status']}, not active")
    requester = (requester or "").strip()
    reason = (reason or "").strip()
    if not requester:
        raise ValueError("requester is required")
    if len(reason) < 8:
        raise ValueError("reason must explain the need (8+ characters)")
    if request_type not in REQUEST_TYPES:
        raise ValueError(
            f"request_type must be one of {', '.join(REQUEST_TYPES)}")
    requested_minutes = int(requested_minutes)
    if requested_minutes <= 0:
        raise ValueError("requested_minutes must be positive")
    policy = polmod.policy_for_account(conn, account)
    if policy is not None and \
            requested_minutes > policy["max_session_minutes"]:
        raise ValueError(
            f"requested {requested_minutes} minutes exceeds policy "
            f"maximum {policy['max_session_minutes']} minutes")
    if request_type == "break_glass" and len(reason) < 20:
        raise ValueError(
            "break-glass requests need a detailed reason (20+ characters)")
    when = requested_at or dbmod.now_iso().replace("Z", "")
    _parse_dt(when, "requested_at")
    # Auto-approve only when the policy does not require approval.
    # Break-glass/emergency always need a human decision recorded.
    auto = policy is not None and not policy["approval_required"] \
        and request_type in ("standard", "vendor")
    status = "approved" if auto else "pending"
    decided = when if auto else ""
    expires = _fmt(_parse_dt(when, "requested_at")
                   + timedelta(hours=APPROVAL_VALID_HOURS)) if auto else ""
    cur = conn.execute(
        "INSERT INTO access_requests(account_id,requester,request_type,"
        "reason,ticket_ref,requested_minutes,status,approver,decision_note,"
        "requested_at,decided_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (account_id, requester, request_type, reason, ticket_ref.strip(),
         requested_minutes, status,
         "auto (policy)" if auto else "",
         "Auto-approved: policy does not require approval." if auto else "",
         when, decided, expires))
    conn.commit()
    dbmod.audit(conn, "request_created",
                f"{requester} -> {account['username']} ({status})")
    return cur.lastrowid


REQUEST_SELECT = (
    "SELECT r.*, a.username, t.name AS target_name FROM access_requests r "
    "JOIN privileged_accounts a ON a.id=r.account_id "
    "JOIN targets t ON t.id=a.target_id ")


def get_request(conn, request_id):
    return conn.execute(REQUEST_SELECT + "WHERE r.id=?",
                        (request_id,)).fetchone()


def list_requests(conn, status="", requester=""):
    sql = REQUEST_SELECT + "WHERE 1=1"
    args = []
    if status:
        sql += " AND r.status=?"
        args.append(status)
    if requester:
        sql += " AND r.requester LIKE ?"
        args.append(f"%{requester}%")
    sql += " ORDER BY r.id DESC"
    return conn.execute(sql, args).fetchall()


def decide_request(conn, request_id, approver, approve=True, note="",
                   decided_at=None):
    request = get_request(conn, request_id)
    if request is None:
        raise ValueError("request not found")
    if request["status"] != "pending":
        raise ValueError(f"request is {request['status']}, not pending")
    approver = (approver or "").strip()
    if not approver:
        raise ValueError("approver is required")
    if approver.lower() == request["requester"].lower():
        raise ValueError(
            "separation of duties: requester cannot approve own request")
    when = decided_at or dbmod.now_iso().replace("Z", "")
    _parse_dt(when, "decided_at")
    status = "approved" if approve else "rejected"
    expires = _fmt(_parse_dt(when, "decided_at")
                   + timedelta(hours=APPROVAL_VALID_HOURS)) if approve else ""
    conn.execute(
        "UPDATE access_requests SET status=?, approver=?, decision_note=?,"
        " decided_at=?, expires_at=? WHERE id=?",
        (status, approver, note.strip(), when, expires, request_id))
    conn.commit()
    dbmod.audit(conn, f"request_{status}",
                f"#{request_id} by {approver}")
    if approve and request["request_type"] in ("break_glass", "emergency"):
        create_task(
            conn, f"Post-review {request['request_type']} request "
            f"#{request_id}",
            "Review the emergency use, check the recording and rotate "
            "the secret afterwards.",
            severity="high", account_id=request["account_id"],
            check_code="break_glass_review", assignee=approver)
    return status


def cancel_request(conn, request_id, by=""):
    request = get_request(conn, request_id)
    if request is None:
        raise ValueError("request not found")
    if request["status"] not in ("pending", "approved"):
        raise ValueError(f"cannot cancel a {request['status']} request")
    conn.execute("UPDATE access_requests SET status='cancelled' WHERE id=?",
                 (request_id,))
    conn.commit()
    dbmod.audit(conn, "request_cancelled", f"#{request_id} by {by}")


def expire_stale_approvals(conn, now):
    """Approved-but-unused requests past their expiry become expired."""
    now_dt = _parse_dt(now, "now")
    count = 0
    for r in list_requests(conn, status="approved"):
        if r["expires_at"] and _parse_dt(r["expires_at"], "expires_at") \
                < now_dt:
            conn.execute(
                "UPDATE access_requests SET status='expired' WHERE id=?",
                (r["id"],))
            count += 1
    conn.commit()
    if count:
        dbmod.audit(conn, "approvals_expired", str(count))
    return count


# --- just-in-time sessions -------------------------------------------------

def start_session(conn, request_id, started_at=None, source_ip="",
                  notes=""):
    request = get_request(conn, request_id)
    if request is None:
        raise ValueError("request not found")
    if request["status"] != "approved":
        raise ValueError(
            f"request is {request['status']}; only approved requests "
            "can start a session")
    when = started_at or dbmod.now_iso().replace("Z", "")
    start = _parse_dt(when, "started_at")
    if request["expires_at"] and \
            _parse_dt(request["expires_at"], "expires_at") < start:
        conn.execute(
            "UPDATE access_requests SET status='expired' WHERE id=?",
            (request_id,))
        conn.commit()
        raise ValueError("approval has expired; request access again")
    account = catalog.get_account(conn, request["account_id"])
    policy = polmod.policy_for_account(conn, account)
    recording = bool(policy["recording_required"]) if policy else True
    planned = _fmt(start + timedelta(
        minutes=request["requested_minutes"]))
    cur = conn.execute(
        "INSERT INTO sessions(request_id,account_id,user_name,status,"
        "started_at,planned_end_at,recording_required,source_ip,notes)"
        " VALUES (?,?,?,'active',?,?,?,?,?)",
        (request_id, request["account_id"], request["requester"], when,
         planned, int(recording), source_ip.strip(), notes.strip()))
    conn.execute("UPDATE access_requests SET status='used' WHERE id=?",
                 (request_id,))
    conn.execute(
        "UPDATE privileged_accounts SET last_used_date=?, updated_at=? "
        "WHERE id=?", (when[:10], dbmod.now_iso(), request["account_id"]))
    conn.commit()
    dbmod.audit(conn, "session_started",
                f"{request['requester']} as {request['username']}")
    return cur.lastrowid


SESSION_SELECT = (
    "SELECT s.*, a.username, t.name AS target_name FROM sessions s "
    "JOIN privileged_accounts a ON a.id=s.account_id "
    "JOIN targets t ON t.id=a.target_id ")


def get_session(conn, session_id):
    return conn.execute(SESSION_SELECT + "WHERE s.id=?",
                        (session_id,)).fetchone()


def list_sessions(conn, status="", account_id=None):
    sql = SESSION_SELECT + "WHERE 1=1"
    args = []
    if status:
        sql += " AND s.status=?"
        args.append(status)
    if account_id:
        sql += " AND s.account_id=?"
        args.append(account_id)
    sql += " ORDER BY s.id DESC"
    return conn.execute(sql, args).fetchall()


def end_session(conn, session_id, ended_at=None, terminated=False,
                notes=""):
    session = get_session(conn, session_id)
    if session is None:
        raise ValueError("session not found")
    if session["status"] != "active":
        raise ValueError(f"session is {session['status']}, not active")
    when = ended_at or dbmod.now_iso().replace("Z", "")
    end = _parse_dt(when, "ended_at")
    start = _parse_dt(session["started_at"], "started_at")
    if end < start:
        raise ValueError("ended_at is before started_at")
    duration = round((end - start).total_seconds() / 60, 1)
    overrun = bool(session["planned_end_at"]) and \
        end > _parse_dt(session["planned_end_at"], "planned_end_at")
    status = "terminated" if terminated else "ended"
    conn.execute(
        "UPDATE sessions SET status=?, ended_at=?, duration_minutes=?,"
        " overrun=?, notes=CASE WHEN ?<>'' THEN ? ELSE notes END "
        "WHERE id=?",
        (status, when, duration, int(overrun), notes.strip(),
         notes.strip(), session_id))
    conn.commit()
    dbmod.audit(conn, f"session_{status}",
                f"#{session_id} {duration} min"
                + (" OVERRUN" if overrun else ""))
    return {"duration_minutes": duration, "overrun": overrun,
            "status": status}


def expire_overdue_sessions(conn, now):
    """Active sessions past planned end are flagged expired (record only)."""
    now_dt = _parse_dt(now, "now")
    overdue = []
    for s in list_sessions(conn, status="active"):
        if s["planned_end_at"] and \
                _parse_dt(s["planned_end_at"], "planned_end_at") < now_dt:
            overdue.append(s)
    return overdue


# --- rotation --------------------------------------------------------------

def record_rotation(conn, account_id, rotation_date, method="automatic",
                    status="success", verified=False, performed_by="",
                    new_fingerprint="", notes=""):
    account = catalog.get_account(conn, account_id)
    if account is None:
        raise ValueError("account not found")
    if method not in ROTATION_METHODS:
        raise ValueError(
            f"method must be one of {', '.join(ROTATION_METHODS)}")
    if status not in ROTATION_STATUSES:
        raise ValueError(
            f"status must be one of {', '.join(ROTATION_STATUSES)}")
    try:
        date.fromisoformat(rotation_date)
    except (TypeError, ValueError):
        raise ValueError("rotation_date must be YYYY-MM-DD") from None
    new_fingerprint = catalog.validate_fingerprint(
        new_fingerprint, "new fingerprint")
    cur = conn.execute(
        "INSERT INTO rotation_events(account_id,rotation_date,method,"
        "status,verified,performed_by,new_fingerprint,notes,created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (account_id, rotation_date, method, status, int(bool(verified)),
         performed_by.strip(), new_fingerprint, notes.strip(),
         dbmod.now_iso()))
    if status == "success":
        conn.execute(
            "UPDATE privileged_accounts SET last_rotated_date=?,"
            " secret_fingerprint=CASE WHEN ?<>'' THEN ? "
            "ELSE secret_fingerprint END, updated_at=? WHERE id=?",
            (rotation_date, new_fingerprint, new_fingerprint,
             dbmod.now_iso(), account_id))
    conn.commit()
    dbmod.audit(conn, f"rotation_{status}",
                f"{account['username']} on {rotation_date}")
    return cur.lastrowid


def list_rotations(conn, account_id=None, status=""):
    sql = ("SELECT e.*, a.username, t.name AS target_name "
           "FROM rotation_events e "
           "JOIN privileged_accounts a ON a.id=e.account_id "
           "JOIN targets t ON t.id=a.target_id WHERE 1=1")
    args = []
    if account_id:
        sql += " AND e.account_id=?"
        args.append(account_id)
    if status:
        sql += " AND e.status=?"
        args.append(status)
    sql += " ORDER BY e.rotation_date DESC, e.id DESC"
    return conn.execute(sql, args).fetchall()


def rotation_schedule(conn, today):
    """Active accounts sorted by next rotation due date (overdue first)."""
    rows = []
    for a in catalog.list_accounts(conn, status="active"):
        age = catalog.account_age_days(a, today)
        due = polmod.next_rotation_due(a)
        overdue_days = None
        if due:
            overdue_days = (date.fromisoformat(today)
                            - date.fromisoformat(due)).days
        rows.append({"account": a, "age_days": age, "due_date": due,
                     "overdue_days": overdue_days,
                     "overdue": age is None or
                     (overdue_days is not None and overdue_days > 0)})
    rows.sort(key=lambda r: (r["due_date"] or "0000-00-00"))
    return rows


# --- session recordings (metadata only) ------------------------------------

def add_recording(conn, session_id, storage_reference,
                  checksum_fingerprint="", size_mb=0):
    session = get_session(conn, session_id)
    if session is None:
        raise ValueError("session not found")
    storage_reference = catalog.validate_reference(
        storage_reference, "storage reference")
    if not storage_reference:
        raise ValueError("storage reference is required")
    checksum_fingerprint = catalog.validate_fingerprint(
        checksum_fingerprint, "checksum fingerprint")
    size_mb = float(size_mb or 0)
    if size_mb < 0:
        raise ValueError("size_mb cannot be negative")
    cur = conn.execute(
        "INSERT INTO session_recordings(session_id,storage_reference,"
        "checksum_fingerprint,size_mb,created_at) VALUES (?,?,?,?,?)",
        (session_id, storage_reference, checksum_fingerprint, size_mb,
         dbmod.now_iso()))
    conn.commit()
    dbmod.audit(conn, "recording_added", f"session {session_id}")
    return cur.lastrowid


def list_recordings(conn, review_status=""):
    sql = ("SELECT rec.*, s.user_name, a.username, t.name AS target_name "
           "FROM session_recordings rec "
           "JOIN sessions s ON s.id=rec.session_id "
           "JOIN privileged_accounts a ON a.id=s.account_id "
           "JOIN targets t ON t.id=a.target_id WHERE 1=1")
    args = []
    if review_status:
        sql += " AND rec.review_status=?"
        args.append(review_status)
    sql += " ORDER BY rec.id DESC"
    return conn.execute(sql, args).fetchall()


def review_recording(conn, recording_id, reviewer, review_status,
                     note="", reviewed_at=None):
    if review_status not in ("approved", "flagged"):
        raise ValueError("review_status must be approved or flagged")
    reviewer = (reviewer or "").strip()
    if not reviewer:
        raise ValueError("reviewer is required")
    row = conn.execute("SELECT * FROM session_recordings WHERE id=?",
                       (recording_id,)).fetchone()
    if row is None:
        raise ValueError("recording not found")
    when = reviewed_at or dbmod.now_iso().replace("Z", "")
    _parse_dt(when, "reviewed_at")
    conn.execute(
        "UPDATE session_recordings SET review_status=?, reviewed_by=?,"
        " reviewed_at=?, review_note=? WHERE id=?",
        (review_status, reviewer, when, note.strip(), recording_id))
    conn.commit()
    dbmod.audit(conn, f"recording_{review_status}",
                f"#{recording_id} by {reviewer}")


def sessions_missing_recording(conn):
    """Ended/terminated sessions that required recording but have none."""
    return conn.execute(
        SESSION_SELECT +
        "WHERE s.recording_required=1 AND s.status IN ('ended','terminated')"
        " AND NOT EXISTS (SELECT 1 FROM session_recordings r "
        "WHERE r.session_id=s.id) ORDER BY s.id DESC").fetchall()


# --- remediation tasks -----------------------------------------------------

def create_task(conn, title, detail="", severity="medium", account_id=None,
                check_code="", assignee="", due_date=""):
    title = (title or "").strip()
    if not title:
        raise ValueError("task title is required")
    if severity not in polmod.SEVERITIES:
        raise ValueError(
            f"severity must be one of {', '.join(polmod.SEVERITIES)}")
    if due_date:
        try:
            date.fromisoformat(due_date)
        except ValueError:
            raise ValueError("due_date must be YYYY-MM-DD") from None
    now = dbmod.now_iso()
    cur = conn.execute(
        "INSERT INTO remediation_tasks(account_id,check_code,title,detail,"
        "severity,assignee,due_date,created_at,updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (account_id, check_code, title, detail.strip(), severity,
         assignee.strip(), due_date, now, now))
    conn.commit()
    dbmod.audit(conn, "task_created", title)
    return cur.lastrowid


def list_tasks(conn, status="", overdue_before=""):
    sql = ("SELECT task.*, a.username, t.name AS target_name "
           "FROM remediation_tasks task "
           "LEFT JOIN privileged_accounts a ON a.id=task.account_id "
           "LEFT JOIN targets t ON t.id=a.target_id WHERE 1=1")
    args = []
    if status:
        sql += " AND task.status=?"
        args.append(status)
    if overdue_before:
        sql += (" AND task.status IN ('open','in_progress') "
                "AND task.due_date<>'' AND task.due_date<?")
        args.append(overdue_before)
    sql += (" ORDER BY CASE task.severity WHEN 'critical' THEN 0 "
            "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, task.id")
    return conn.execute(sql, args).fetchall()


def update_task_status(conn, task_id, status):
    if status not in TASK_STATUSES:
        raise ValueError(
            f"status must be one of {', '.join(TASK_STATUSES)}")
    row = conn.execute("SELECT * FROM remediation_tasks WHERE id=?",
                       (task_id,)).fetchone()
    if row is None:
        raise ValueError("task not found")
    closed = dbmod.now_iso() if status in ("done", "accepted_risk") else ""
    conn.execute(
        "UPDATE remediation_tasks SET status=?, updated_at=?, closed_at=? "
        "WHERE id=?", (status, dbmod.now_iso(), closed, task_id))
    conn.commit()
    dbmod.audit(conn, "task_status", f"#{task_id} -> {status}")


def generate_tasks_from_findings(conn, today, due_in_days=14):
    """One open task per (account, check); duplicates are skipped."""
    due = (date.fromisoformat(today)
           + timedelta(days=due_in_days)).isoformat()
    created = 0
    for assessment in polmod.all_assessments(conn, today):
        account = assessment["account"]
        for finding in assessment["findings"]:
            exists = conn.execute(
                "SELECT 1 FROM remediation_tasks WHERE account_id=? AND "
                "check_code=? AND status IN ('open','in_progress')",
                (account["id"], finding["code"])).fetchone()
            if exists:
                continue
            create_task(
                conn,
                f"{finding['title']}: {account['username']} "
                f"on {account['target_name']}",
                f"{finding['detail']} {finding['hint']}",
                severity=finding["severity"], account_id=account["id"],
                check_code=finding["code"],
                assignee=account["owner"], due_date=due)
            created += 1
    return created
