import pytest

import catalog
import policies as polmod
import workflow as wf
from conftest import TODAY

REQ_AT = "2026-12-19T08:30:00"


def _request(conn, healthy, **kwargs):
    kwargs.setdefault("requested_at", REQ_AT)
    return wf.create_request(conn, healthy["account_id"], "Jane Doe",
                             "Patch the ERP server tonight", **kwargs)


def _approved(conn, healthy, **kwargs):
    rid = _request(conn, healthy, **kwargs)
    wf.decide_request(conn, rid, "IT Manager", approve=True,
                      decided_at="2026-12-19T08:45:00")
    return rid


# --- requests ---------------------------------------------------------------

def test_create_request_pending_by_default(conn, healthy):
    rid = _request(conn, healthy)
    req = wf.get_request(conn, rid)
    assert req["status"] == "pending"
    assert req["username"] == "da.m.kadim"


def test_request_validation(conn, healthy):
    aid = healthy["account_id"]
    with pytest.raises(ValueError):
        wf.create_request(conn, 9999, "Jane", "valid reason here")
    with pytest.raises(ValueError):
        wf.create_request(conn, aid, "", "valid reason here")
    with pytest.raises(ValueError):
        wf.create_request(conn, aid, "Jane", "short")
    with pytest.raises(ValueError):
        wf.create_request(conn, aid, "Jane", "valid reason here",
                          requested_minutes=0)
    with pytest.raises(ValueError):
        wf.create_request(conn, aid, "Jane", "valid reason here",
                          request_type="sneaky")


def test_request_minutes_capped_by_policy(conn, healthy):
    # default policy max is 240 minutes
    with pytest.raises(ValueError):
        _request(conn, healthy, requested_minutes=241)
    assert _request(conn, healthy, requested_minutes=240)


def test_request_for_disabled_account_rejected(conn, make_target):
    tid = make_target()
    aid = catalog.create_account(conn, "gone", tid, status="disabled")
    with pytest.raises(ValueError):
        wf.create_request(conn, aid, "Jane", "valid reason here")


def test_break_glass_needs_detailed_reason(conn, healthy):
    with pytest.raises(ValueError):
        wf.create_request(
            conn, healthy["account_id"], "Jane", "emergency now",
            request_type="break_glass", requested_at=REQ_AT)


def test_auto_approve_when_policy_allows(conn, make_target):
    weak = polmod.create_policy(conn, "Weak", approval_required=False)
    tid = make_target()
    aid = catalog.create_account(conn, "admin", tid, policy_id=weak)
    rid = wf.create_request(conn, aid, "Jane", "routine maintenance work",
                            requested_at=REQ_AT)
    req = wf.get_request(conn, rid)
    assert req["status"] == "approved"
    assert req["expires_at"] == "2026-12-20T08:30:00"


def test_break_glass_never_auto_approved(conn, make_target):
    weak = polmod.create_policy(conn, "Weak", approval_required=False)
    tid = make_target()
    aid = catalog.create_account(conn, "bg", tid, policy_id=weak)
    rid = wf.create_request(
        conn, aid, "Jane",
        "emergency: domain controller is down, incident INC-1",
        request_type="break_glass", requested_at=REQ_AT)
    assert wf.get_request(conn, rid)["status"] == "pending"


def test_approve_sets_expiry_24h(conn, healthy):
    rid = _approved(conn, healthy)
    req = wf.get_request(conn, rid)
    assert req["status"] == "approved"
    assert req["expires_at"] == "2026-12-20T08:45:00"
    assert req["approver"] == "IT Manager"


def test_requester_cannot_approve_own_request(conn, healthy):
    rid = _request(conn, healthy)
    with pytest.raises(ValueError):
        wf.decide_request(conn, rid, "jane doe", approve=True)


def test_reject_request(conn, healthy):
    rid = _request(conn, healthy)
    assert wf.decide_request(conn, rid, "IT Manager", approve=False,
                             note="Use your named account") == "rejected"
    assert wf.get_request(conn, rid)["expires_at"] == ""


def test_decide_twice_rejected(conn, healthy):
    rid = _approved(conn, healthy)
    with pytest.raises(ValueError):
        wf.decide_request(conn, rid, "Other Manager", approve=True)


def test_cancel_request(conn, healthy):
    rid = _request(conn, healthy)
    wf.cancel_request(conn, rid, by="Jane Doe")
    assert wf.get_request(conn, rid)["status"] == "cancelled"
    with pytest.raises(ValueError):
        wf.cancel_request(conn, rid)


def test_break_glass_approval_creates_review_task(conn, healthy):
    rid = wf.create_request(
        conn, healthy["account_id"], "Jane Doe",
        "emergency: ERP down and normal admins locked out, INC-9",
        request_type="break_glass", requested_at=REQ_AT)
    wf.decide_request(conn, rid, "IT Manager", approve=True,
                      decided_at="2026-12-19T09:00:00")
    tasks = wf.list_tasks(conn)
    assert any(t["check_code"] == "break_glass_review" for t in tasks)


def test_expire_stale_approvals(conn, healthy):
    rid = _approved(conn, healthy)
    assert wf.expire_stale_approvals(conn, "2026-12-20T08:44:00") == 0
    assert wf.expire_stale_approvals(conn, "2026-12-20T08:46:00") == 1
    assert wf.get_request(conn, rid)["status"] == "expired"


def test_list_requests_filter(demo_conn):
    assert len(wf.list_requests(demo_conn, status="pending")) == 1
    assert len(wf.list_requests(demo_conn, status="rejected")) == 1
    assert wf.list_requests(demo_conn, requester="Mohamed")


# --- sessions ---------------------------------------------------------------

def test_start_and_end_session(conn, healthy):
    rid = _approved(conn, healthy, requested_minutes=120)
    sid = wf.start_session(conn, rid, started_at="2026-12-19T09:00:00",
                           source_ip="10.10.4.25")
    session = wf.get_session(conn, sid)
    assert session["status"] == "active"
    assert session["planned_end_at"] == "2026-12-19T11:00:00"
    assert session["recording_required"] == 1
    assert wf.get_request(conn, rid)["status"] == "used"
    result = wf.end_session(conn, sid, ended_at="2026-12-19T10:30:00")
    assert result == {"duration_minutes": 90.0, "overrun": False,
                      "status": "ended"}


def test_session_overrun_flagged(conn, healthy):
    rid = _approved(conn, healthy, requested_minutes=60)
    sid = wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    result = wf.end_session(conn, sid, ended_at="2026-12-19T11:00:00")
    assert result["overrun"] is True
    assert wf.get_session(conn, sid)["overrun"] == 1


def test_start_session_requires_approved(conn, healthy):
    rid = _request(conn, healthy)
    with pytest.raises(ValueError):
        wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")


def test_start_session_after_approval_expiry(conn, healthy):
    rid = _approved(conn, healthy)
    with pytest.raises(ValueError):
        wf.start_session(conn, rid, started_at="2026-12-21T09:00:00")
    assert wf.get_request(conn, rid)["status"] == "expired"


def test_end_session_validation(conn, healthy):
    rid = _approved(conn, healthy)
    sid = wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    with pytest.raises(ValueError):
        wf.end_session(conn, sid, ended_at="2026-12-19T08:00:00")
    wf.end_session(conn, sid, ended_at="2026-12-19T10:00:00")
    with pytest.raises(ValueError):
        wf.end_session(conn, sid, ended_at="2026-12-19T10:30:00")
    with pytest.raises(ValueError):
        wf.end_session(conn, 9999)


def test_terminate_session(conn, healthy):
    rid = _approved(conn, healthy)
    sid = wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    result = wf.end_session(conn, sid, ended_at="2026-12-19T09:20:00",
                            terminated=True)
    assert result["status"] == "terminated"


def test_session_updates_last_used(conn, healthy):
    rid = _approved(conn, healthy)
    wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    account = catalog.get_account(conn, healthy["account_id"])
    assert account["last_used_date"] == TODAY


def test_overdue_active_sessions(conn, healthy):
    rid = _approved(conn, healthy, requested_minutes=60)
    wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    assert wf.expire_overdue_sessions(conn, "2026-12-19T09:30:00") == []
    assert len(wf.expire_overdue_sessions(
        conn, "2026-12-19T10:30:00")) == 1


# --- rotation ---------------------------------------------------------------

def test_record_rotation_updates_account(conn, healthy):
    wf.record_rotation(conn, healthy["account_id"], TODAY,
                       method="automatic", verified=True,
                       new_fingerprint="0123456789abcdef")
    account = catalog.get_account(conn, healthy["account_id"])
    assert account["last_rotated_date"] == TODAY
    assert account["secret_fingerprint"] == "0123456789abcdef"


def test_failed_rotation_does_not_update_account(conn, healthy):
    wf.record_rotation(conn, healthy["account_id"], TODAY, status="failed")
    account = catalog.get_account(conn, healthy["account_id"])
    assert account["last_rotated_date"] == "2026-12-10"
    assert len(wf.list_rotations(conn, status="failed")) == 1


def test_rotation_validation(conn, healthy):
    aid = healthy["account_id"]
    with pytest.raises(ValueError):
        wf.record_rotation(conn, 9999, TODAY)
    with pytest.raises(ValueError):
        wf.record_rotation(conn, aid, "19-12-2026")
    with pytest.raises(ValueError):
        wf.record_rotation(conn, aid, TODAY, method="telepathy")
    with pytest.raises(ValueError):
        wf.record_rotation(conn, aid, TODAY, status="maybe")
    with pytest.raises(ValueError):
        wf.record_rotation(conn, aid, TODAY,
                           new_fingerprint="RealPassword!")


def test_rotation_schedule_overdue_first(demo_conn):
    schedule = wf.rotation_schedule(demo_conn, TODAY)
    assert schedule[0]["overdue"] is True
    overdue = [r for r in schedule if r["overdue"]]
    # administrator, sa, svc-backup, admin.old, hradmin (never)
    assert len(overdue) >= 5
    usernames = {r["account"]["username"] for r in overdue}
    assert "hradmin" in usernames  # never rotated counts as overdue


# --- recordings -------------------------------------------------------------

def _ended_session(conn, healthy):
    rid = _approved(conn, healthy)
    sid = wf.start_session(conn, rid, started_at="2026-12-19T09:00:00")
    wf.end_session(conn, sid, ended_at="2026-12-19T10:00:00")
    return sid


def test_recording_lifecycle(conn, healthy):
    sid = _ended_session(conn, healthy)
    assert len(wf.sessions_missing_recording(conn)) == 1
    rec = wf.add_recording(conn, sid, "recordings://pam/2026-12-19/1",
                           checksum_fingerprint="aabbccddeeff0011",
                           size_mb=12.5)
    assert wf.sessions_missing_recording(conn) == []
    assert len(wf.list_recordings(conn, review_status="pending")) == 1
    wf.review_recording(conn, rec, "IT Manager", "approved",
                        reviewed_at="2026-12-19T17:00:00")
    assert wf.list_recordings(conn)[0]["review_status"] == "approved"


def test_recording_validation(conn, healthy):
    sid = _ended_session(conn, healthy)
    with pytest.raises(ValueError):
        wf.add_recording(conn, 9999, "recordings://x")
    with pytest.raises(ValueError):
        wf.add_recording(conn, sid, "")
    with pytest.raises(ValueError):
        wf.add_recording(conn, sid, "recordings://x",
                         checksum_fingerprint="not hex!")
    with pytest.raises(ValueError):
        wf.add_recording(conn, sid, "recordings://x", size_mb=-1)
    rec = wf.add_recording(conn, sid, "recordings://x")
    with pytest.raises(ValueError):
        wf.review_recording(conn, rec, "IT Manager", "pending")
    with pytest.raises(ValueError):
        wf.review_recording(conn, rec, "", "approved")
    with pytest.raises(ValueError):
        wf.review_recording(conn, 9999, "IT Manager", "approved")


def test_flagged_recording(demo_conn):
    flagged = wf.list_recordings(demo_conn, review_status="flagged")
    assert len(flagged) == 1
    assert flagged[0]["username"] == "breakglass01"


# --- tasks ------------------------------------------------------------------

def test_task_lifecycle(conn):
    tid = wf.create_task(conn, "Disable dormant account",
                         severity="high", assignee="IT Manager",
                         due_date="2026-12-25")
    wf.update_task_status(conn, tid, "in_progress")
    wf.update_task_status(conn, tid, "done")
    task = wf.list_tasks(conn)[0]
    assert task["status"] == "done"
    assert task["closed_at"]
    with pytest.raises(ValueError):
        wf.update_task_status(conn, tid, "whatever")
    with pytest.raises(ValueError):
        wf.create_task(conn, "")
    with pytest.raises(ValueError):
        wf.create_task(conn, "x", severity="urgent!!")
    with pytest.raises(ValueError):
        wf.create_task(conn, "x", due_date="next week")


def test_generate_tasks_deduplicates(demo_conn):
    before = len(wf.list_tasks(demo_conn))
    assert before > 0
    created = wf.generate_tasks_from_findings(demo_conn, TODAY)
    assert created == 0  # demo already generated them
    assert len(wf.list_tasks(demo_conn)) == before


def test_generate_tasks_from_scratch(conn, make_target, make_policy):
    make_policy(is_default=True)
    tid = make_target()
    catalog.create_account(conn, "bad-admin", tid, shared=True)
    created = wf.generate_tasks_from_findings(conn, TODAY)
    assert created >= 4
    assert wf.generate_tasks_from_findings(conn, TODAY) == 0
    # closing one lets it be regenerated
    task = wf.list_tasks(conn)[0]
    wf.update_task_status(conn, task["id"], "done")
    assert wf.generate_tasks_from_findings(conn, TODAY) == 1


def test_overdue_tasks_filter(demo_conn):
    assert wf.list_tasks(demo_conn, overdue_before="2027-06-01")
    assert wf.list_tasks(demo_conn, overdue_before="2020-01-01") == []
