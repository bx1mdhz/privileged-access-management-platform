import compliance as comp
import db as dbmod
import reports as rep
from conftest import TODAY


def test_demo_counts(demo_conn):
    counts = dbmod.table_counts(demo_conn)
    assert counts["targets"] == 8
    assert counts["access_policies"] == 3
    assert counts["privileged_accounts"] == 12
    assert counts["access_requests"] == 8
    assert counts["sessions"] == 5
    assert counts["session_recordings"] == 4
    assert counts["rotation_events"] == 7
    assert counts["remediation_tasks"] > 10
    assert counts["audit_log"] > 20


def test_demo_is_idempotent(conn):
    import demo_data
    first = demo_data.load_demo(conn, TODAY)
    second = demo_data.load_demo(conn, TODAY)
    assert first["privileged_accounts"] == second["privileged_accounts"]


def test_health_score_demo(demo_conn):
    score = comp.health_score(demo_conn, TODAY)
    assert 0 <= score < 85  # demo estate has real problems
    assert comp.health_band(score) in ("fair", "at-risk", "critical")


def test_health_score_empty_and_healthy(conn, healthy):
    assert comp.health_score(conn, TODAY) == 100


def test_dashboard_metrics_demo(demo_conn):
    m = comp.dashboard_metrics(demo_conn, TODAY, f"{TODAY}T23:59:59")
    assert m["targets"] == 8
    assert m["active_accounts"] == 11
    assert m["shared_accounts"] == 3
    assert m["mfa_missing"] >= 4
    assert m["pending_requests"] == 1
    assert m["session_overruns"] == 1
    assert m["sessions_missing_recording"] == 1
    assert m["recordings_flagged"] == 1
    assert m["recordings_pending_review"] == 1
    assert m["findings"] == sum(m["findings_by_severity"].values())
    assert m["top_risky"][0]["risk"] >= m["top_risky"][-1]["risk"]


def test_risk_distribution(demo_conn):
    dist = comp.risk_distribution(demo_conn, TODAY)
    assert sum(dist.values()) == 11
    assert dist["critical"] + dist["high"] >= 2


def test_activity_window(demo_conn):
    activity = comp.activity_last_days(demo_conn, TODAY, days=30)
    assert activity["requests"] == 8
    assert activity["sessions"] == 5
    assert activity["requests_rejected"] == 1
    assert activity["rotations_failed"] == 1
    assert activity["session_minutes"] > 0


def test_findings_sorted_and_shaped(demo_conn):
    findings = rep.findings(demo_conn, TODAY)
    assert findings
    assert findings[0]["severity"] == "critical"
    for f in findings:
        assert f["title"] and f["detail"] and f["hint"]
        assert 0 <= f["risk"] <= 100


def test_markdown_report(demo_conn):
    report = rep.markdown_report(demo_conn, TODAY)
    assert "# Privileged Access Management Report" in report
    assert "Platform health:" in report
    assert "administrator" in report
    assert "Rotation schedule" in report
    assert "never a real secret" in report
    assert "KADIM Mohamed" in report


def test_accounts_csv(demo_conn):
    body = rep.accounts_csv(demo_conn, TODAY)
    lines = body.strip().splitlines()
    assert lines[0].startswith("username,target,account_type")
    assert len(lines) == 13  # header + 12 accounts
    assert "vault://prod/dc/da.m.kadim" in body
    assert "password" not in body.lower().splitlines()[0]


def test_findings_csv(demo_conn):
    body = rep.findings_csv(demo_conn, TODAY)
    assert body.splitlines()[0].startswith("severity,check,title")
    assert "mfa_missing" in body
    assert "shared_account" in body


def test_requests_sessions_tasks_csv(demo_conn):
    assert "break_glass" in rep.requests_csv(demo_conn)
    sessions = rep.sessions_csv(demo_conn)
    assert sessions.splitlines()[0].startswith("id,user,username")
    assert ",yes," in sessions  # the overrun session
    tasks = rep.tasks_csv(demo_conn)
    assert tasks.splitlines()[0].startswith("id,severity,status,title")
    assert len(tasks.strip().splitlines()) > 10


def test_no_secret_anywhere_in_exports(demo_conn):
    for body in (rep.markdown_report(demo_conn, TODAY),
                 rep.accounts_csv(demo_conn, TODAY),
                 rep.findings_csv(demo_conn, TODAY)):
        assert "password=" not in body
        assert "hunter2" not in body
