#!/usr/bin/env python3
"""CLI for the Privileged Access Management Platform.

Metadata only — no command accepts or stores a real secret.
Examples:
  python3 cli.py demo
  python3 cli.py summary
  python3 cli.py accounts
  python3 cli.py checks
  python3 cli.py report > pam-report.md
"""
import argparse
import sys
from datetime import date, datetime

import catalog
import compliance as comp
import db as dbmod
import demo_data
import policies as polmod
import reports as rep
import workflow as wf


def today():
    return date.today().isoformat()


def now():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def cmd_summary(conn, args):
    m = comp.dashboard_metrics(conn, today(), now())
    print(f"Platform health: {m['health_score']}/100 ({m['health_band']})")
    print(f"Targets: {m['targets']}  Accounts: {m['accounts']} "
          f"({m['active_accounts']} active)")
    print(f"Shared: {m['shared_accounts']}  MFA missing: "
          f"{m['mfa_missing']}  Dormant: {m['dormant']}  "
          f"Rotation overdue: {m['rotation_overdue']}")
    print(f"Findings: {m['findings']} "
          f"(critical {m['findings_by_severity']['critical']}, "
          f"high {m['findings_by_severity']['high']}, "
          f"medium {m['findings_by_severity']['medium']}, "
          f"low {m['findings_by_severity']['low']})")
    print(f"Pending requests: {m['pending_requests']}  Active sessions: "
          f"{m['active_sessions']}  Overruns: {m['session_overruns']}")
    print(f"Recordings pending review: "
          f"{m['recordings_pending_review']}  Missing recordings: "
          f"{m['sessions_missing_recording']}")
    print(f"Open tasks: {m['open_tasks']} ({m['overdue_tasks']} overdue)")
    print("\nHighest-risk accounts:")
    for a in m["top_risky"]:
        acc = a["account"]
        print(f"  {a['risk']:3d} ({a['band']})  {acc['username']} on "
              f"{acc['target_name']} — {len(a['findings'])} finding(s)")


def cmd_accounts(conn, args):
    for a in polmod.all_assessments(conn, today(), active_only=False):
        acc = a["account"]
        print(f"#{acc['id']} {acc['username']} @ {acc['target_name']} "
              f"[{acc['account_type']}/{acc['status']}] risk={a['risk']} "
              f"mfa={'yes' if acc['mfa_enabled'] else 'NO'} "
              f"shared={'YES' if acc['shared'] else 'no'} "
              f"rotated={acc['last_rotated_date'] or 'never'} "
              f"vault={acc['vault_reference'] or '-'}")


def cmd_targets(conn, args):
    counts = catalog.target_account_counts(conn)
    for t in catalog.list_targets(conn):
        print(f"#{t['id']} {t['name']} [{t['target_type']}/"
              f"{t['environment']}/{t['criticality']}/{t['status']}] "
              f"accounts={counts.get(t['id'], 0)} owner={t['owner'] or '-'}")


def cmd_checks(conn, args):
    for f in rep.findings(conn, today()):
        print(f"[{f['severity']}] {f['title']}: {f['username']} on "
              f"{f['target_name']} — {f['detail']}")


def cmd_requests(conn, args):
    for r in wf.list_requests(conn, status=args.status or ""):
        print(f"#{r['id']} [{r['status']}] {r['requester']} -> "
              f"{r['username']} @ {r['target_name']} "
              f"({r['request_type']}, {r['requested_minutes']} min) "
              f"{r['reason']}")


def cmd_sessions(conn, args):
    for s in wf.list_sessions(conn, status=args.status or ""):
        print(f"#{s['id']} [{s['status']}] {s['user_name']} as "
              f"{s['username']} @ {s['target_name']} "
              f"{s['started_at']} -> {s['ended_at'] or '...'} "
              f"duration={s['duration_minutes'] or '-'} "
              f"{'OVERRUN' if s['overrun'] else ''}")


def cmd_rotation_due(conn, args):
    for r in wf.rotation_schedule(conn, today()):
        acc = r["account"]
        print(f"{'OVERDUE' if r['overdue'] else 'ok     '} "
              f"{acc['username']} @ {acc['target_name']} "
              f"last={acc['last_rotated_date'] or 'never'} "
              f"due={r['due_date'] or '-'}")


def cmd_tasks(conn, args):
    for t in wf.list_tasks(conn, status=args.status or ""):
        print(f"#{t['id']} [{t['severity']}/{t['status']}] {t['title']} "
              f"(assignee {t['assignee'] or '-'}, due {t['due_date'] or '-'})")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Privileged Access Management Platform (metadata only)")
    parser.add_argument("--db", default=None, help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="load demo data (replaces current data)")
    sub.add_parser("summary")
    sub.add_parser("accounts")
    sub.add_parser("targets")
    sub.add_parser("checks")
    p = sub.add_parser("requests")
    p.add_argument("--status", default="")
    p = sub.add_parser("sessions")
    p.add_argument("--status", default="")
    sub.add_parser("rotation-due")
    p = sub.add_parser("tasks")
    p.add_argument("--status", default="")
    sub.add_parser("generate-tasks")
    sub.add_parser("report", help="print Markdown report")
    p = sub.add_parser("export", help="print a CSV export")
    p.add_argument("kind", choices=["accounts", "findings", "requests",
                                    "sessions", "tasks"])
    p = sub.add_parser("add-target")
    p.add_argument("name")
    p.add_argument("--type", default="server", dest="target_type")
    p.add_argument("--criticality", default="medium")
    p.add_argument("--owner", default="")
    p = sub.add_parser("add-account",
                       help="metadata only: vault reference, no secret")
    p.add_argument("username")
    p.add_argument("target_id", type=int)
    p.add_argument("--type", default="local_admin", dest="account_type")
    p.add_argument("--owner", default="")
    p.add_argument("--vault-reference", default="")
    p.add_argument("--mfa", action="store_true")
    p.add_argument("--shared", action="store_true")
    p = sub.add_parser("request")
    p.add_argument("account_id", type=int)
    p.add_argument("requester")
    p.add_argument("reason")
    p.add_argument("--minutes", type=int, default=60)
    p.add_argument("--type", default="standard", dest="request_type")
    p = sub.add_parser("approve")
    p.add_argument("request_id", type=int)
    p.add_argument("approver")
    p = sub.add_parser("reject")
    p.add_argument("request_id", type=int)
    p.add_argument("approver")
    p.add_argument("--note", default="")
    p = sub.add_parser("start-session")
    p.add_argument("request_id", type=int)
    p = sub.add_parser("end-session")
    p.add_argument("session_id", type=int)
    p = sub.add_parser("rotate")
    p.add_argument("account_id", type=int)
    p.add_argument("--date", default="")
    p.add_argument("--method", default="manual")
    p.add_argument("--verified", action="store_true")

    args = parser.parse_args(argv)
    conn = dbmod.get_db(args.db)
    try:
        if args.command == "demo":
            counts = demo_data.load_demo(conn, today())
            print("Demo data loaded:", counts)
        elif args.command == "summary":
            cmd_summary(conn, args)
        elif args.command == "accounts":
            cmd_accounts(conn, args)
        elif args.command == "targets":
            cmd_targets(conn, args)
        elif args.command == "checks":
            cmd_checks(conn, args)
        elif args.command == "requests":
            cmd_requests(conn, args)
        elif args.command == "sessions":
            cmd_sessions(conn, args)
        elif args.command == "rotation-due":
            cmd_rotation_due(conn, args)
        elif args.command == "tasks":
            cmd_tasks(conn, args)
        elif args.command == "generate-tasks":
            print("Created", wf.generate_tasks_from_findings(conn, today()),
                  "task(s)")
        elif args.command == "report":
            print(rep.markdown_report(conn, today()))
        elif args.command == "export":
            print({
                "accounts": lambda: rep.accounts_csv(conn, today()),
                "findings": lambda: rep.findings_csv(conn, today()),
                "requests": lambda: rep.requests_csv(conn),
                "sessions": lambda: rep.sessions_csv(conn),
                "tasks": lambda: rep.tasks_csv(conn),
            }[args.kind](), end="")
        elif args.command == "add-target":
            print("Target id:", catalog.create_target(
                conn, args.name, target_type=args.target_type,
                criticality=args.criticality, owner=args.owner))
        elif args.command == "add-account":
            print("Account id:", catalog.create_account(
                conn, args.username, args.target_id,
                account_type=args.account_type, owner=args.owner,
                vault_reference=args.vault_reference, mfa_enabled=args.mfa,
                shared=args.shared))
        elif args.command == "request":
            print("Request id:", wf.create_request(
                conn, args.account_id, args.requester, args.reason,
                requested_minutes=args.minutes,
                request_type=args.request_type))
        elif args.command == "approve":
            print(wf.decide_request(conn, args.request_id, args.approver))
        elif args.command == "reject":
            print(wf.decide_request(conn, args.request_id, args.approver,
                                    approve=False, note=args.note))
        elif args.command == "start-session":
            print("Session id:", wf.start_session(conn, args.request_id))
        elif args.command == "end-session":
            print(wf.end_session(conn, args.session_id))
        elif args.command == "rotate":
            print("Rotation id:", wf.record_rotation(
                conn, args.account_id, args.date or today(),
                method=args.method, verified=args.verified))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
