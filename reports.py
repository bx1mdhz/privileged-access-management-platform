"""Findings, Markdown report and CSV exports.

Exports contain metadata only — vault references and fingerprints,
never a real secret (none is stored).
"""
import csv
import io

import catalog
import compliance as comp
import policies as polmod
import workflow as wf


def findings(conn, today):
    result = []
    for assessment in polmod.all_assessments(conn, today):
        for finding in assessment["findings"]:
            result.append({**finding, "risk": assessment["risk"]})
    order = {s: i for i, s in enumerate(polmod.SEVERITIES)}
    result.sort(key=lambda f: (order[f["severity"]], -f["risk"]))
    return result


def _csv(rows, header):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(header)
    writer.writerows(rows)
    return out.getvalue()


def accounts_csv(conn, today):
    rows = []
    for a in polmod.all_assessments(conn, today, active_only=False):
        acc = a["account"]
        rows.append([
            acc["username"], acc["target_name"], acc["account_type"],
            acc["status"], acc["owner"], acc["custodian"],
            acc["vault_reference"], acc["secret_fingerprint"],
            "yes" if acc["mfa_enabled"] else "no",
            "yes" if acc["shared"] else "no",
            acc["last_rotated_date"], a["rotation_age"] if
            a["rotation_age"] is not None else "",
            polmod.next_rotation_due(acc), acc["last_used_date"],
            a["risk"], a["band"], len(a["findings"])])
    return _csv(rows, ["username", "target", "account_type", "status",
                       "owner", "custodian", "vault_reference",
                       "secret_fingerprint", "mfa_enabled", "shared",
                       "last_rotated_date", "rotation_age_days",
                       "next_rotation_due", "last_used_date", "risk_score",
                       "risk_band", "findings"])


def findings_csv(conn, today):
    rows = [[f["severity"], f["code"], f["title"], f["username"],
             f["target_name"], f["risk"], f["detail"], f["hint"]]
            for f in findings(conn, today)]
    return _csv(rows, ["severity", "check", "title", "username", "target",
                       "account_risk", "detail", "remediation"])


def requests_csv(conn):
    rows = [[r["id"], r["requester"], r["username"], r["target_name"],
             r["request_type"], r["requested_minutes"], r["status"],
             r["approver"], r["ticket_ref"], r["requested_at"],
             r["decided_at"], r["reason"]]
            for r in wf.list_requests(conn)]
    return _csv(rows, ["id", "requester", "username", "target",
                       "request_type", "requested_minutes", "status",
                       "approver", "ticket_ref", "requested_at",
                       "decided_at", "reason"])


def sessions_csv(conn):
    rows = [[s["id"], s["user_name"], s["username"], s["target_name"],
             s["status"], s["started_at"], s["planned_end_at"],
             s["ended_at"], s["duration_minutes"] or "",
             "yes" if s["overrun"] else "no",
             "yes" if s["recording_required"] else "no", s["source_ip"]]
            for s in wf.list_sessions(conn)]
    return _csv(rows, ["id", "user", "username", "target", "status",
                       "started_at", "planned_end_at", "ended_at",
                       "duration_minutes", "overrun",
                       "recording_required", "source_ip"])


def tasks_csv(conn):
    rows = [[t["id"], t["severity"], t["status"], t["title"],
             t["username"] or "", t["target_name"] or "", t["check_code"],
             t["assignee"], t["due_date"]]
            for t in wf.list_tasks(conn)]
    return _csv(rows, ["id", "severity", "status", "title", "username",
                       "target", "check", "assignee", "due_date"])


def markdown_report(conn, today):
    m = comp.dashboard_metrics(conn, today)
    activity = comp.activity_last_days(conn, today)
    lines = [
        "# Privileged Access Management Report",
        "",
        f"Generated: {today} · By KADIM Mohamed",
        "",
        "> Metadata only: this report contains vault references and "
        "fingerprints, never a real secret.",
        "",
        "## Summary",
        "",
        f"- **Platform health: {m['health_score']}/100 "
        f"({m['health_band']})**",
        f"- Targets: {m['targets']} · Privileged accounts: "
        f"{m['accounts']} ({m['active_accounts']} active)",
        f"- Shared accounts: {m['shared_accounts']} · MFA missing: "
        f"{m['mfa_missing']} · Dormant: {m['dormant']}",
        f"- Rotation overdue/unknown: {m['rotation_overdue']}",
        f"- Findings: {m['findings']} "
        f"(critical {m['findings_by_severity']['critical']}, "
        f"high {m['findings_by_severity']['high']}, "
        f"medium {m['findings_by_severity']['medium']}, "
        f"low {m['findings_by_severity']['low']})",
        f"- Pending requests: {m['pending_requests']} · Active "
        f"sessions: {m['active_sessions']} · Session overruns: "
        f"{m['session_overruns']}",
        f"- Recordings pending review: "
        f"{m['recordings_pending_review']} · Flagged: "
        f"{m['recordings_flagged']} · Sessions missing recording: "
        f"{m['sessions_missing_recording']}",
        f"- Open remediation tasks: {m['open_tasks']} "
        f"({m['overdue_tasks']} overdue)",
        "",
        f"Last {activity['days']} days: {activity['requests']} requests, "
        f"{activity['sessions']} sessions "
        f"({activity['session_minutes']} minutes), "
        f"{activity['rotations']} rotations "
        f"({activity['rotations_failed']} failed).",
        "",
        "## Highest-risk accounts",
        "",
        "| Account | Target | Type | Risk | Findings |",
        "|---|---|---|---|---|",
    ]
    for a in m["top_risky"]:
        acc = a["account"]
        lines.append(
            f"| {acc['username']} | {acc['target_name']} | "
            f"{acc['account_type']} | {a['risk']} ({a['band']}) | "
            f"{len(a['findings'])} |")
    lines += ["", "## Findings", "",
              "| Severity | Check | Account | Target | Detail |",
              "|---|---|---|---|---|"]
    for f in findings(conn, today):
        detail = f["detail"].replace("|", "/")
        lines.append(f"| {f['severity']} | {f['title']} | "
                     f"{f['username']} | {f['target_name']} | {detail} |")
    lines += ["", "## Rotation schedule (soonest first)", "",
              "| Account | Target | Last rotated | Next due | Status |",
              "|---|---|---|---|---|"]
    for r in wf.rotation_schedule(conn, today):
        acc = r["account"]
        status = "OVERDUE" if r["overdue"] else "ok"
        lines.append(f"| {acc['username']} | {acc['target_name']} | "
                     f"{acc['last_rotated_date'] or 'never'} | "
                     f"{r['due_date'] or '-'} | {status} |")
    lines += ["", "## Open remediation tasks", ""]
    open_tasks = [t for t in wf.list_tasks(conn)
                  if t["status"] in ("open", "in_progress")]
    if open_tasks:
        for t in open_tasks:
            lines.append(f"- [{t['severity']}] {t['title']} "
                         f"(assignee: {t['assignee'] or '-'}, "
                         f"due: {t['due_date'] or '-'})")
    else:
        lines.append("- None.")
    lines.append("")
    return "\n".join(lines)
