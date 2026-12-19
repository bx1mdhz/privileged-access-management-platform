"""Platform health score, dashboard metrics and trend-style summaries."""
from collections import Counter
from datetime import date, timedelta

import catalog
import policies as polmod
import workflow as wf

SEVERITY_DEDUCTION = {"critical": 8, "high": 4, "medium": 2, "low": 1}


def health_score(conn, today):
    """100 minus deductions for findings, scaled by account count so a
    bigger estate is not punished just for being bigger."""
    assessments = polmod.all_assessments(conn, today)
    if not assessments:
        return 100
    deduction = 0
    for a in assessments:
        deduction += sum(SEVERITY_DEDUCTION[f["severity"]]
                         for f in a["findings"])
    # Average deduction per account, capped so one bad account cannot
    # zero the whole platform, but a uniformly bad estate scores low.
    score = 100 - min(100, round(deduction / len(assessments) * 3.5))
    return max(0, score)


def health_band(score):
    if score >= 85:
        return "healthy"
    if score >= 65:
        return "fair"
    if score >= 40:
        return "at-risk"
    return "critical"


def dashboard_metrics(conn, today, now=None):
    now = now or f"{today}T23:59:59"
    assessments = polmod.all_assessments(conn, today)
    findings = [f for a in assessments for f in a["findings"]]
    by_severity = Counter(f["severity"] for f in findings)
    by_check = Counter(f["code"] for f in findings)
    accounts = catalog.list_accounts(conn)
    active = [a for a in accounts if a["status"] == "active"]
    score = health_score(conn, today)
    schedule = wf.rotation_schedule(conn, today)
    requests = wf.list_requests(conn)
    sessions = wf.list_sessions(conn)
    recordings = wf.list_recordings(conn)
    tasks = wf.list_tasks(conn)
    return {
        "health_score": score,
        "health_band": health_band(score),
        "targets": len(catalog.list_targets(conn)),
        "accounts": len(accounts),
        "active_accounts": len(active),
        "shared_accounts": sum(1 for a in active if a["shared"]),
        "mfa_missing": sum(1 for a in active if not a["mfa_enabled"]),
        "dormant": by_check.get("dormant_account", 0),
        "rotation_overdue": sum(1 for r in schedule if r["overdue"]),
        "findings": len(findings),
        "findings_by_severity": {s: by_severity.get(s, 0)
                                 for s in polmod.SEVERITIES},
        "findings_by_check": dict(by_check.most_common()),
        "pending_requests": sum(1 for r in requests
                                if r["status"] == "pending"),
        "approved_requests": sum(1 for r in requests
                                 if r["status"] == "approved"),
        "break_glass_requests": sum(
            1 for r in requests if r["request_type"] == "break_glass"),
        "active_sessions": sum(1 for s in sessions
                               if s["status"] == "active"),
        "overdue_sessions": len(wf.expire_overdue_sessions(conn, now)),
        "session_overruns": sum(1 for s in sessions if s["overrun"]),
        "recordings_pending_review": sum(
            1 for r in recordings if r["review_status"] == "pending"),
        "recordings_flagged": sum(
            1 for r in recordings if r["review_status"] == "flagged"),
        "sessions_missing_recording": len(
            wf.sessions_missing_recording(conn)),
        "open_tasks": sum(1 for t in tasks
                          if t["status"] in ("open", "in_progress")),
        "overdue_tasks": len(wf.list_tasks(conn, overdue_before=today)),
        "top_risky": assessments[:8],
        "assessments": assessments,
    }


def risk_distribution(conn, today):
    bands = Counter(a["band"]
                    for a in polmod.all_assessments(conn, today))
    return {band: bands.get(band, 0)
            for band in ("critical", "high", "medium", "low")}


def activity_last_days(conn, today, days=30):
    """Requests/sessions/rotations counts inside a recent window."""
    since = (date.fromisoformat(today) - timedelta(days=days)).isoformat()
    requests = [r for r in wf.list_requests(conn)
                if r["requested_at"][:10] >= since]
    sessions = [s for s in wf.list_sessions(conn)
                if s["started_at"][:10] >= since]
    rotations = [r for r in wf.list_rotations(conn)
                 if r["rotation_date"] >= since]
    return {
        "days": days,
        "requests": len(requests),
        "requests_approved": sum(1 for r in requests
                                 if r["status"] in ("approved", "used")),
        "requests_rejected": sum(1 for r in requests
                                 if r["status"] == "rejected"),
        "sessions": len(sessions),
        "session_minutes": round(sum(
            s["duration_minutes"] or 0 for s in sessions), 1),
        "rotations": len(rotations),
        "rotations_failed": sum(1 for r in rotations
                                if r["status"] == "failed"),
    }
