"""Demo data: fictional Atlas IT Services (Agadir) privileged-access
estate with a realistic mix of healthy accounts and real problems
(shared admin, no MFA, overdue rotation, dormant account, ...).

All names, references and fingerprints are invented. No real secret.
"""
from datetime import date, timedelta

import catalog
import db as dbmod
import policies as polmod
import workflow as wf


def _d(today, days_ago):
    return (date.fromisoformat(today) - timedelta(days=days_ago)).isoformat()


def _dt(today, days_ago, hour=9, minute=0):
    return f"{_d(today, days_ago)}T{hour:02d}:{minute:02d}:00"


def load_demo(conn, today):
    dbmod.clear_all(conn)

    strict = polmod.create_policy(
        conn, "Tier-0 strict",
        "Domain controllers and break-glass: MFA, approval, recording, "
        "2-hour sessions, 30-day rotation.",
        mfa_required=True, approval_required=True, max_session_minutes=120,
        rotation_max_age_days=30, dormant_days=60, allow_shared=False,
        recording_required=True)
    standard = polmod.create_policy(
        conn, "Standard privileged",
        "Default policy for servers and network devices.",
        mfa_required=True, approval_required=True, max_session_minutes=240,
        rotation_max_age_days=90, dormant_days=90, allow_shared=False,
        recording_required=True, is_default=True)
    legacy = polmod.create_policy(
        conn, "Legacy application (weak)",
        "Old application policy kept for comparison — too permissive.",
        mfa_required=False, approval_required=False,
        max_session_minutes=720, rotation_max_age_days=365,
        dormant_days=365, allow_shared=True, recording_required=False)

    dc = catalog.create_target(
        conn, "DC-AGADIR-01", "domain_controller", "dc01.atlas.local",
        criticality="critical", owner="IT Manager", location="Agadir HQ")
    erp = catalog.create_target(
        conn, "ERP-SERVER", "server", "erp.atlas.local",
        criticality="critical", owner="Sara Benali", location="Agadir HQ")
    db = catalog.create_target(
        conn, "DB-ERP-01", "database", "db01.atlas.local",
        criticality="high", owner="Sara Benali", location="Agadir HQ")
    fw = catalog.create_target(
        conn, "FW-EDGE-01", "network_device", "fw01.atlas.local",
        criticality="high", owner="Network Team", location="Agadir HQ")
    cloud = catalog.create_target(
        conn, "Cloud tenant", "cloud_account", "atlas-cloud",
        criticality="critical", owner="IT Manager", location="Cloud")
    backup = catalog.create_target(
        conn, "BACKUP-NAS", "server", "nas01.atlas.local",
        criticality="medium", owner="Youssef Amrani",
        location="Agadir HQ")
    old_app = catalog.create_target(
        conn, "Old HR application", "application", "hr-old.atlas.local",
        criticality="medium", owner="", location="Agadir HQ")
    retired = catalog.create_target(
        conn, "OLD-FILE-SERVER", "server", "files-old.atlas.local",
        criticality="low", owner="IT Manager", status="retired",
        location="Storage room")

    def account(username, target, **kw):
        kw.setdefault("owner", "IT Manager")
        kw.setdefault("custodian", "Vault")
        return catalog.create_account(conn, username, target, **kw)

    # Healthy Tier-0 accounts.
    da = account("da.m.kadim", dc, account_type="domain_admin",
                 policy_id=strict, owner="Mohamed Kadim",
                 vault_reference="vault://prod/dc/da.m.kadim",
                 secret_fingerprint="a1b2c3d4e5f60718", mfa_enabled=True,
                 rotation_interval_days=30, last_rotated_date=_d(today, 9),
                 last_used_date=_d(today, 2))
    break_glass = account(
        "breakglass01", dc, account_type="break_glass", policy_id=strict,
        vault_reference="vault://prod/dc/breakglass01",
        secret_fingerprint="0011223344556677", mfa_enabled=True,
        rotation_interval_days=30, last_rotated_date=_d(today, 12),
        last_used_date=_d(today, 10),
        notes="Sealed emergency account; use needs post-review.")
    cloud_admin = account(
        "cloud.root.admin", cloud, account_type="cloud_admin",
        policy_id=strict, vault_reference="vault://prod/cloud/root",
        secret_fingerprint="8899aabbccddeeff", mfa_enabled=True,
        rotation_interval_days=30, last_rotated_date=_d(today, 5),
        last_used_date=_d(today, 1))
    # Problems on purpose.
    shared_admin = account(
        "administrator", erp, account_type="local_admin",
        policy_id=standard, owner="Sara Benali", custodian="",
        vault_reference="", mfa_enabled=False, shared=True,
        rotation_interval_days=90, last_rotated_date=_d(today, 210),
        last_used_date=_d(today, 1),
        notes="Shared by the whole support team — replace it.")
    db_admin = account(
        "sa", db, account_type="database_admin", policy_id=standard,
        owner="Sara Benali", vault_reference="vault://prod/db/sa",
        secret_fingerprint="deadbeefcafef00d", mfa_enabled=False,
        rotation_interval_days=90, last_rotated_date=_d(today, 140),
        last_used_date=_d(today, 3))
    fw_admin = account(
        "fw-admin", fw, account_type="network_admin", policy_id=standard,
        owner="Network Team", vault_reference="vault://prod/fw/fw-admin",
        secret_fingerprint="0123456789abcdef", mfa_enabled=True,
        rotation_interval_days=90, last_rotated_date=_d(today, 40),
        last_used_date=_d(today, 6))
    backup_svc = account(
        "svc-backup", backup, account_type="service", policy_id=standard,
        owner="Youssef Amrani", vault_reference="vault://prod/nas/svc-backup",
        secret_fingerprint="fedcba9876543210", mfa_enabled=False,
        shared=True, rotation_interval_days=180,
        last_rotated_date=_d(today, 300), last_used_date=_d(today, 0),
        notes="Backup service account, also used interactively.")
    dormant = account(
        "admin.old", erp, account_type="local_admin", policy_id=standard,
        owner="", custodian="", vault_reference="vault://prod/erp/admin.old",
        mfa_enabled=False, rotation_interval_days=90,
        last_rotated_date=_d(today, 400), last_used_date=_d(today, 260),
        notes="Left by a former contractor.")
    legacy_admin = account(
        "hradmin", old_app, account_type="application_admin",
        policy_id=legacy, owner="", custodian="HR office",
        vault_reference="", mfa_enabled=False, shared=True,
        rotation_interval_days=365, last_rotated_date="",
        last_used_date=_d(today, 20))
    root_linux = account(
        "root", backup, account_type="root", policy_id=standard,
        owner="Youssef Amrani", vault_reference="vault://prod/nas/root",
        secret_fingerprint="13579bdf2468ace0", mfa_enabled=True,
        rotation_interval_days=90, last_rotated_date=_d(today, 80),
        last_used_date=_d(today, 15))
    retired_acc = account(
        "administrator", retired, account_type="local_admin",
        policy_id=standard, vault_reference="vault://prod/old/admin",
        mfa_enabled=True, rotation_interval_days=90,
        last_rotated_date=_d(today, 30), last_used_date=_d(today, 30),
        notes="Target retired but account still active.")
    disabled = account(
        "da.former.employee", dc, account_type="domain_admin",
        policy_id=strict, vault_reference="vault://prod/dc/da.former",
        mfa_enabled=True, status="disabled", rotation_interval_days=30,
        last_rotated_date=_d(today, 20), last_used_date=_d(today, 45))

    # Rotation history.
    for acc, days, method, status, verified in [
            (da, 39, "automatic", "success", True),
            (da, 9, "automatic", "success", True),
            (cloud_admin, 5, "automatic", "success", True),
            (db_admin, 140, "manual", "success", False),
            (db_admin, 20, "automatic", "failed", False),
            (fw_admin, 40, "automatic", "success", True),
            (shared_admin, 210, "manual", "success", False)]:
        wf.record_rotation(conn, acc, _d(today, days), method=method,
                           status=status, verified=verified,
                           performed_by="PAM rotation job"
                           if method == "automatic" else "Sara Benali")

    # Requests + sessions (approved, used, pending, rejected, break-glass).
    def used_session(account_id, requester, days_ago, minutes,
                     actual_minutes, request_type="standard",
                     reason="Planned maintenance window work",
                     approver="IT Manager", recording=True,
                     review="approved"):
        rid = wf.create_request(
            conn, account_id, requester, reason,
            requested_minutes=minutes, request_type=request_type,
            ticket_ref=f"CHG-{1000 + days_ago}",
            requested_at=_dt(today, days_ago, 8, 30))
        wf.decide_request(conn, rid, approver, approve=True,
                          note="Approved for the change window.",
                          decided_at=_dt(today, days_ago, 8, 45))
        sid = wf.start_session(conn, rid, started_at=_dt(today, days_ago, 9),
                               source_ip="10.10.4.25")
        end_minute = actual_minutes % 60
        end_hour = 9 + actual_minutes // 60
        wf.end_session(conn, sid,
                       ended_at=_dt(today, days_ago, end_hour, end_minute))
        if recording:
            rec = wf.add_recording(
                conn, sid, f"recordings://pam/{_d(today, days_ago)}/{sid}",
                checksum_fingerprint="aabbccddeeff0011", size_mb=42.5)
            if review and review != "pending":
                wf.review_recording(conn, rec, "IT Manager", review,
                                    note="Reviewed, work matches ticket.",
                                    reviewed_at=_dt(today, days_ago, 17))
        return rid, sid

    used_session(da, "Mohamed Kadim", 2, 120, 75)
    used_session(fw_admin, "Network Team", 6, 120, 190,
                 reason="Firewall rule change for new branch",
                 recording=True, review="pending")  # overrun
    used_session(db_admin, "Sara Benali", 3, 240, 130,
                 reason="ERP database index maintenance",
                 recording=False)  # missing recording
    used_session(break_glass, "Mohamed Kadim", 10, 60, 45,
                 request_type="break_glass",
                 reason="Domain controller failure, normal admin "
                        "accounts locked out during incident INC-77",
                 recording=True, review="flagged")
    used_session(cloud_admin, "Mohamed Kadim", 1, 60, 35,
                 reason="Cloud tenant security review")
    # Pending + rejected + approved-not-used.
    wf.create_request(conn, shared_admin, "Support Agent",
                      "Need to restart the ERP print service",
                      requested_minutes=60, ticket_ref="INC-901",
                      requested_at=_dt(today, 0, 8, 15))
    rejected = wf.create_request(
        conn, dormant, "Former Contractor",
        "Checking old server configuration files",
        requested_minutes=120, requested_at=_dt(today, 4, 10))
    wf.decide_request(conn, rejected, "IT Manager", approve=False,
                      note="Account is dormant; use your named account.",
                      decided_at=_dt(today, 4, 11))
    approved = wf.create_request(
        conn, root_linux, "Youssef Amrani",
        "NAS firmware update and disk check", requested_minutes=120,
        ticket_ref="CHG-2044", requested_at=_dt(today, 0, 9))
    wf.decide_request(conn, approved, "IT Manager", approve=True,
                      decided_at=_dt(today, 0, 9, 20))

    wf.generate_tasks_from_findings(conn, today)
    dbmod.audit(conn, "demo_loaded", "Atlas IT Services demo data")
    return dbmod.table_counts(conn)
