#!/usr/bin/env python3
"""Flask web UI — Privileged Access Management Platform, port 3131.

Offline governance/audit tool for your own organisation. Metadata only:
no real secret is stored, no target is contacted, no real access is
granted. Accounts keep a vault reference and fingerprint only.
"""
from datetime import date, datetime

from flask import Flask, Response, abort, redirect, render_template, \
    request, url_for

import catalog
import compliance as comp
import db as dbmod
import demo_data
import policies as polmod
import reports as rep
import workflow as wf

app = Flask(__name__)


def conn():
    return dbmod.get_db()


def today():
    return date.today().isoformat()


def now():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def _int_or_none(value):
    return int(value) if value else None


@app.errorhandler(404)
def not_found(exc):
    return render_template("error.html", message="Page not found."), 404


@app.route("/")
def dashboard():
    with conn() as c:
        metrics = comp.dashboard_metrics(c, today(), now())
        audit = dbmod.recent_audit(c, 10)
        findings = rep.findings(c, today())[:8]
        pending = wf.list_requests(c, status="pending")
        overdue_sessions = wf.expire_overdue_sessions(c, now())
        distribution = comp.risk_distribution(c, today())
    return render_template("dashboard.html", m=metrics, audit=audit,
                           findings=findings, pending=pending,
                           overdue_sessions=overdue_sessions,
                           distribution=distribution, today=today())


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c, today())
    return redirect(url_for("dashboard"))


# --- targets ---------------------------------------------------------------

@app.route("/targets", methods=["GET", "POST"])
def target_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                catalog.create_target(
                    c, request.form["name"],
                    target_type=request.form.get("target_type", "server"),
                    hostname=request.form.get("hostname", ""),
                    environment=request.form.get("environment",
                                                 "production"),
                    criticality=request.form.get("criticality", "medium"),
                    owner=request.form.get("owner", ""),
                    location=request.form.get("location", ""),
                    notes=request.form.get("notes", ""))
                return redirect(url_for("target_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        targets = catalog.list_targets(
            c, search=request.args.get("q", ""),
            criticality=request.args.get("criticality", ""),
            status=request.args.get("status", ""))
        counts = catalog.target_account_counts(c)
    return render_template("targets.html", targets=targets, counts=counts,
                           types=catalog.TARGET_TYPES,
                           environments=catalog.ENVIRONMENTS,
                           criticalities=catalog.CRITICALITIES, error=error)


@app.route("/targets/<int:target_id>", methods=["GET", "POST"])
def target_detail(target_id):
    error = None
    with conn() as c:
        target = catalog.get_target(c, target_id)
        if target is None:
            abort(404)
        if request.method == "POST":
            try:
                if request.form.get("action") == "status":
                    catalog.update_target_status(
                        c, target_id, request.form["status"])
                else:
                    catalog.create_account(
                        c, request.form["username"], target_id,
                        account_type=request.form.get("account_type",
                                                      "local_admin"),
                        policy_id=_int_or_none(
                            request.form.get("policy_id")),
                        owner=request.form.get("owner", ""),
                        custodian=request.form.get("custodian", ""),
                        vault_reference=request.form.get(
                            "vault_reference", ""),
                        secret_fingerprint=request.form.get(
                            "secret_fingerprint", ""),
                        mfa_enabled=bool(request.form.get("mfa_enabled")),
                        shared=bool(request.form.get("shared")),
                        rotation_interval_days=request.form.get(
                            "rotation_interval_days") or 90,
                        last_rotated_date=request.form.get(
                            "last_rotated_date", ""),
                        last_used_date=request.form.get("last_used_date",
                                                        ""))
                return redirect(url_for("target_detail",
                                        target_id=target_id))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        accounts = catalog.list_accounts(c, target_id=target_id)
        assessments = {a["id"]: polmod.account_assessment(c, a, today())
                       for a in accounts}
        policies = polmod.list_policies(c)
    return render_template("target_detail.html", target=target,
                           accounts=accounts, assessments=assessments,
                           policies=policies,
                           account_types=catalog.ACCOUNT_TYPES,
                           statuses=catalog.TARGET_STATUSES, error=error)


# --- accounts --------------------------------------------------------------

@app.route("/accounts", methods=["GET", "POST"])
def account_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                catalog.create_account(
                    c, request.form["username"],
                    int(request.form["target_id"]),
                    account_type=request.form.get("account_type",
                                                  "local_admin"),
                    policy_id=_int_or_none(request.form.get("policy_id")),
                    owner=request.form.get("owner", ""),
                    custodian=request.form.get("custodian", ""),
                    vault_reference=request.form.get("vault_reference", ""),
                    secret_fingerprint=request.form.get(
                        "secret_fingerprint", ""),
                    mfa_enabled=bool(request.form.get("mfa_enabled")),
                    shared=bool(request.form.get("shared")),
                    rotation_interval_days=request.form.get(
                        "rotation_interval_days") or 90,
                    last_rotated_date=request.form.get(
                        "last_rotated_date", ""),
                    last_used_date=request.form.get("last_used_date", ""))
                return redirect(url_for("account_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        accounts = catalog.list_accounts(
            c, search=request.args.get("q", ""),
            account_type=request.args.get("account_type", ""),
            status=request.args.get("status", ""),
            shared_only=bool(request.args.get("shared")),
            mfa_missing_only=bool(request.args.get("mfa_missing")))
        assessments = {a["id"]: polmod.account_assessment(c, a, today())
                       for a in accounts}
        targets = catalog.list_targets(c)
        policies = polmod.list_policies(c)
    return render_template("accounts.html", accounts=accounts,
                           assessments=assessments, targets=targets,
                           policies=policies,
                           account_types=catalog.ACCOUNT_TYPES,
                           statuses=catalog.ACCOUNT_STATUSES, error=error)


@app.route("/accounts/<int:account_id>", methods=["GET", "POST"])
def account_detail(account_id):
    error = None
    with conn() as c:
        account = catalog.get_account(c, account_id)
        if account is None:
            abort(404)
        if request.method == "POST":
            try:
                action = request.form.get("action")
                if action == "update":
                    catalog.update_account(
                        c, account_id,
                        owner=request.form.get("owner", ""),
                        custodian=request.form.get("custodian", ""),
                        vault_reference=request.form.get(
                            "vault_reference", ""),
                        mfa_enabled=bool(request.form.get("mfa_enabled")),
                        shared=bool(request.form.get("shared")),
                        status=request.form.get("status", "active"))
                elif action == "rotate":
                    wf.record_rotation(
                        c, account_id,
                        request.form.get("rotation_date") or today(),
                        method=request.form.get("method", "manual"),
                        verified=bool(request.form.get("verified")),
                        performed_by=request.form.get("performed_by", ""),
                        new_fingerprint=request.form.get(
                            "new_fingerprint", ""))
                elif action == "request":
                    wf.create_request(
                        c, account_id, request.form["requester"],
                        request.form["reason"],
                        requested_minutes=request.form.get(
                            "requested_minutes") or 60,
                        request_type=request.form.get("request_type",
                                                      "standard"),
                        ticket_ref=request.form.get("ticket_ref", ""))
                    return redirect(url_for("request_list"))
                return redirect(url_for("account_detail",
                                        account_id=account_id))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        account = catalog.get_account(c, account_id)
        assessment = polmod.account_assessment(c, account, today())
        policy = polmod.policy_for_account(c, account)
        rotations = wf.list_rotations(c, account_id=account_id)
        sessions = wf.list_sessions(c, account_id=account_id)
        tasks = [t for t in wf.list_tasks(c)
                 if t["account_id"] == account_id]
    return render_template("account_detail.html", account=account,
                           assessment=assessment, policy=policy,
                           rotations=rotations, sessions=sessions,
                           tasks=tasks, statuses=catalog.ACCOUNT_STATUSES,
                           rotation_methods=wf.ROTATION_METHODS,
                           request_types=wf.REQUEST_TYPES,
                           next_due=polmod.next_rotation_due(account),
                           today=today(), error=error)


# --- policies --------------------------------------------------------------

@app.route("/policies", methods=["GET", "POST"])
def policy_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                polmod.create_policy(
                    c, request.form["name"],
                    description=request.form.get("description", ""),
                    mfa_required=bool(request.form.get("mfa_required")),
                    approval_required=bool(
                        request.form.get("approval_required")),
                    max_session_minutes=request.form.get(
                        "max_session_minutes") or 240,
                    rotation_max_age_days=request.form.get(
                        "rotation_max_age_days") or 90,
                    dormant_days=request.form.get("dormant_days") or 90,
                    allow_shared=bool(request.form.get("allow_shared")),
                    recording_required=bool(
                        request.form.get("recording_required")),
                    is_default=bool(request.form.get("is_default")))
                return redirect(url_for("policy_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        policies = polmod.list_policies(c)
        counts = {}
        for a in catalog.list_accounts(c):
            counts[a["policy_id"]] = counts.get(a["policy_id"], 0) + 1
    return render_template("policies.html", policies=policies,
                           counts=counts, error=error)


@app.route("/policies/<int:policy_id>", methods=["GET", "POST"])
def policy_detail(policy_id):
    error = None
    with conn() as c:
        policy = polmod.get_policy(c, policy_id)
        if policy is None:
            abort(404)
        if request.method == "POST":
            try:
                polmod.update_policy(
                    c, policy_id,
                    mfa_required=bool(request.form.get("mfa_required")),
                    approval_required=bool(
                        request.form.get("approval_required")),
                    max_session_minutes=request.form.get(
                        "max_session_minutes") or 240,
                    rotation_max_age_days=request.form.get(
                        "rotation_max_age_days") or 90,
                    dormant_days=request.form.get("dormant_days") or 90,
                    allow_shared=bool(request.form.get("allow_shared")),
                    recording_required=bool(
                        request.form.get("recording_required")))
                return redirect(url_for("policy_detail",
                                        policy_id=policy_id))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        policy = polmod.get_policy(c, policy_id)
        accounts = [a for a in catalog.list_accounts(c)
                    if a["policy_id"] == policy_id]
    return render_template("policy_detail.html", policy=policy,
                           accounts=accounts, error=error)


# --- requests / sessions ---------------------------------------------------

@app.route("/requests", methods=["GET", "POST"])
def request_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                wf.create_request(
                    c, int(request.form["account_id"]),
                    request.form["requester"], request.form["reason"],
                    requested_minutes=request.form.get(
                        "requested_minutes") or 60,
                    request_type=request.form.get("request_type",
                                                  "standard"),
                    ticket_ref=request.form.get("ticket_ref", ""))
                return redirect(url_for("request_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        requests = wf.list_requests(
            c, status=request.args.get("status", ""))
        accounts = catalog.list_accounts(c, status="active")
    return render_template("requests.html", requests=requests,
                           accounts=accounts,
                           request_types=wf.REQUEST_TYPES,
                           statuses=wf.REQUEST_STATUSES, error=error)


@app.route("/requests/<int:request_id>", methods=["GET", "POST"])
def request_detail(request_id):
    error = None
    with conn() as c:
        req = wf.get_request(c, request_id)
        if req is None:
            abort(404)
        if request.method == "POST":
            try:
                action = request.form.get("action")
                if action in ("approve", "reject"):
                    wf.decide_request(
                        c, request_id, request.form["approver"],
                        approve=action == "approve",
                        note=request.form.get("note", ""))
                elif action == "cancel":
                    wf.cancel_request(c, request_id,
                                      request.form.get("by", ""))
                elif action == "start":
                    wf.start_session(
                        c, request_id,
                        source_ip=request.form.get("source_ip", ""))
                    return redirect(url_for("session_list"))
                return redirect(url_for("request_detail",
                                        request_id=request_id))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        req = wf.get_request(c, request_id)
        account = catalog.get_account(c, req["account_id"])
        sessions = [s for s in wf.list_sessions(c)
                    if s["request_id"] == request_id]
    return render_template("request_detail.html", req=req, account=account,
                           sessions=sessions, error=error)


@app.route("/sessions", methods=["GET", "POST"])
def session_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                action = request.form.get("action")
                if action == "end":
                    wf.end_session(c, int(request.form["session_id"]),
                                   terminated=bool(
                                       request.form.get("terminated")))
                elif action == "recording":
                    wf.add_recording(
                        c, int(request.form["session_id"]),
                        request.form["storage_reference"],
                        checksum_fingerprint=request.form.get(
                            "checksum_fingerprint", ""),
                        size_mb=request.form.get("size_mb") or 0)
                elif action == "review":
                    wf.review_recording(
                        c, int(request.form["recording_id"]),
                        request.form["reviewer"],
                        request.form["review_status"],
                        note=request.form.get("note", ""))
                return redirect(url_for("session_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        sessions = wf.list_sessions(c, status=request.args.get("status",
                                                               ""))
        recordings = wf.list_recordings(c)
        missing = wf.sessions_missing_recording(c)
        overdue = wf.expire_overdue_sessions(c, now())
    return render_template("sessions.html", sessions=sessions,
                           recordings=recordings, missing=missing,
                           overdue=overdue, statuses=wf.SESSION_STATUSES,
                           error=error)


@app.route("/rotation")
def rotation_page():
    with conn() as c:
        schedule = wf.rotation_schedule(c, today())
        events = wf.list_rotations(c)
    return render_template("rotation.html", schedule=schedule,
                           events=events, today=today())


@app.route("/tasks", methods=["GET", "POST"])
def task_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                action = request.form.get("action")
                if action == "generate":
                    wf.generate_tasks_from_findings(c, today())
                elif action == "status":
                    wf.update_task_status(
                        c, int(request.form["task_id"]),
                        request.form["status"])
                elif action == "create":
                    wf.create_task(
                        c, request.form["title"],
                        detail=request.form.get("detail", ""),
                        severity=request.form.get("severity", "medium"),
                        assignee=request.form.get("assignee", ""),
                        due_date=request.form.get("due_date", ""))
                return redirect(url_for("task_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        tasks = wf.list_tasks(c, status=request.args.get("status", ""))
    return render_template("tasks.html", tasks=tasks,
                           statuses=wf.TASK_STATUSES,
                           severities=polmod.SEVERITIES, today=today(),
                           error=error)


@app.route("/reports")
def reports_page():
    with conn() as c:
        metrics = comp.dashboard_metrics(c, today(), now())
        findings = rep.findings(c, today())
        activity = comp.activity_last_days(c, today())
    return render_template("reports.html", m=metrics, findings=findings,
                           activity=activity, today=today())


@app.route("/reports/report.md")
def download_report():
    with conn() as c:
        body = rep.markdown_report(c, today())
    return Response(body, mimetype="text/markdown", headers={
        "Content-Disposition":
            "attachment; filename=pam-report.md"})


@app.route("/reports/<kind>.csv")
def download_csv(kind):
    with conn() as c:
        builders = {
            "accounts": lambda: rep.accounts_csv(c, today()),
            "findings": lambda: rep.findings_csv(c, today()),
            "requests": lambda: rep.requests_csv(c),
            "sessions": lambda: rep.sessions_csv(c),
            "tasks": lambda: rep.tasks_csv(c),
        }
        if kind not in builders:
            abort(404)
        body = builders[kind]()
    return Response(body, mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename={kind}.csv"})


@app.route("/history")
def history():
    with conn() as c:
        audit = dbmod.recent_audit(c, 200)
    return render_template("history.html", audit=audit)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131, debug=False)
