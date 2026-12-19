import pytest

import catalog
import db as dbmod
import policies as polmod
from conftest import TODAY


# --- schema safety: no secrets ---------------------------------------------

def test_schema_has_no_secret_columns(conn):
    for table in dbmod.TABLES:
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        for col in cols:
            assert "password" not in col
            assert col not in ("secret", "token", "private_key")


def test_fingerprint_must_be_hex():
    assert catalog.validate_fingerprint("A1B2C3D4") == "a1b2c3d4"
    assert catalog.validate_fingerprint("") == ""
    with pytest.raises(ValueError):
        catalog.validate_fingerprint("MyRealPassword123!")
    with pytest.raises(ValueError):
        catalog.validate_fingerprint("abc")  # too short


def test_reference_rejects_embedded_secret():
    assert catalog.validate_reference("vault://prod/dc/admin")
    for bad in ("password=hunter2", "secret=xyz", "-----BEGIN PRIVATE KEY",
                "vault://has space"):
        with pytest.raises(ValueError):
            catalog.validate_reference(bad)


# --- targets ----------------------------------------------------------------

def test_create_and_get_target(conn, make_target):
    tid = make_target(hostname="erp.atlas.local")
    target = catalog.get_target(conn, tid)
    assert target["name"] == "ERP-SERVER"
    assert target["status"] == "active"


def test_target_name_required(conn):
    with pytest.raises(ValueError):
        catalog.create_target(conn, "  ")


def test_target_duplicate_name_rejected(conn, make_target):
    make_target()
    with pytest.raises(ValueError):
        make_target()


@pytest.mark.parametrize("field,value", [
    ("target_type", "spaceship"), ("environment", "moon"),
    ("criticality", "extreme"), ("status", "gone")])
def test_target_invalid_enums(conn, field, value):
    with pytest.raises(ValueError):
        catalog.create_target(conn, "X", **{field: value})


def test_list_targets_search_and_filters(conn, make_target):
    make_target("DC-01", target_type="domain_controller")
    make_target("NAS-01", criticality="low", status="retired")
    assert len(catalog.list_targets(conn)) == 2
    assert [t["name"] for t in catalog.list_targets(conn, search="DC")] \
        == ["DC-01"]
    assert len(catalog.list_targets(conn, criticality="low")) == 1
    assert len(catalog.list_targets(conn, status="retired")) == 1


def test_update_target_status(conn, make_target):
    tid = make_target()
    catalog.update_target_status(conn, tid, "maintenance")
    assert catalog.get_target(conn, tid)["status"] == "maintenance"
    with pytest.raises(ValueError):
        catalog.update_target_status(conn, tid, "exploded")
    with pytest.raises(ValueError):
        catalog.update_target_status(conn, 9999, "active")


# --- accounts ---------------------------------------------------------------

def test_create_account_defaults(conn, make_target):
    tid = make_target()
    aid = catalog.create_account(conn, "admin", tid)
    account = catalog.get_account(conn, aid)
    assert account["target_name"] == "ERP-SERVER"
    assert account["mfa_enabled"] == 0
    assert account["status"] == "active"


def test_account_duplicate_on_same_target_rejected(conn, make_target):
    tid = make_target()
    catalog.create_account(conn, "admin", tid)
    with pytest.raises(ValueError):
        catalog.create_account(conn, "admin", tid)


def test_same_username_on_different_targets_ok(conn, make_target):
    a = make_target("A")
    b = make_target("B")
    catalog.create_account(conn, "administrator", a)
    catalog.create_account(conn, "administrator", b)
    assert len(catalog.list_accounts(conn, search="administrator")) == 2


def test_account_unknown_target_rejected(conn):
    with pytest.raises(ValueError):
        catalog.create_account(conn, "admin", 4242)


def test_account_unknown_policy_rejected(conn, make_target):
    tid = make_target()
    with pytest.raises(ValueError):
        catalog.create_account(conn, "admin", tid, policy_id=4242)


@pytest.mark.parametrize("kwargs", [
    {"account_type": "superuser"}, {"status": "zombie"},
    {"rotation_interval_days": 0}, {"rotation_interval_days": -5},
    {"last_rotated_date": "19/12/2026"}, {"last_used_date": "soon"},
    {"vault_reference": "password=hunter2"},
    {"secret_fingerprint": "not-hex!"}])
def test_account_invalid_fields(conn, make_target, kwargs):
    tid = make_target()
    with pytest.raises(ValueError):
        catalog.create_account(conn, "admin", tid, **kwargs)


def test_account_username_rules(conn, make_target):
    tid = make_target()
    with pytest.raises(ValueError):
        catalog.create_account(conn, "", tid)
    with pytest.raises(ValueError):
        catalog.create_account(conn, "two words", tid)


def test_list_accounts_filters(conn, make_target):
    tid = make_target()
    catalog.create_account(conn, "shared-admin", tid, shared=True)
    catalog.create_account(conn, "mfa-admin", tid, mfa_enabled=True)
    catalog.create_account(conn, "old-admin", tid, status="disabled")
    assert len(catalog.list_accounts(conn, shared_only=True)) == 1
    assert len(catalog.list_accounts(conn, mfa_missing_only=True)) == 2
    assert len(catalog.list_accounts(conn, status="disabled")) == 1
    assert len(catalog.list_accounts(conn, target_id=tid)) == 3


def test_update_account(conn, healthy):
    aid = healthy["account_id"]
    catalog.update_account(conn, aid, owner="New Owner", shared=True)
    account = catalog.get_account(conn, aid)
    assert account["owner"] == "New Owner"
    assert account["shared"] == 1
    with pytest.raises(ValueError):
        catalog.update_account(conn, aid, password="hunter2")
    with pytest.raises(ValueError):
        catalog.update_account(conn, 9999, owner="x")


def test_account_age_helpers(conn, make_target):
    tid = make_target()
    aid = catalog.create_account(
        conn, "admin", tid, last_rotated_date="2026-12-09",
        last_used_date="2026-12-19")
    account = catalog.get_account(conn, aid)
    assert catalog.account_age_days(account, TODAY) == 10
    assert catalog.days_since_used(account, TODAY) == 0
    aid2 = catalog.create_account(conn, "never", tid)
    account2 = catalog.get_account(conn, aid2)
    assert catalog.account_age_days(account2, TODAY) is None
    assert catalog.days_since_used(account2, TODAY) is None


# --- policies ---------------------------------------------------------------

def test_policy_defaults_and_default_flag(conn, make_policy):
    first = make_policy("First", is_default=True)
    second = make_policy("Second", is_default=True)
    assert polmod.default_policy(conn)["id"] == second
    assert polmod.get_policy(conn, first)["is_default"] == 0


def test_policy_validation(conn):
    with pytest.raises(ValueError):
        polmod.create_policy(conn, "")
    with pytest.raises(ValueError):
        polmod.create_policy(conn, "X", max_session_minutes=0)
    with pytest.raises(ValueError):
        polmod.create_policy(conn, "X", rotation_max_age_days=-1)
    polmod.create_policy(conn, "X")
    with pytest.raises(ValueError):
        polmod.create_policy(conn, "X")


def test_update_policy(conn, make_policy):
    pid = make_policy()
    polmod.update_policy(conn, pid, max_session_minutes=60,
                         approval_required=False)
    policy = polmod.get_policy(conn, pid)
    assert policy["max_session_minutes"] == 60
    assert policy["approval_required"] == 0
    with pytest.raises(ValueError):
        polmod.update_policy(conn, pid, nonsense=1)
    with pytest.raises(ValueError):
        polmod.update_policy(conn, 9999, max_session_minutes=60)


def test_policy_for_account_falls_back_to_default(conn, make_target,
                                                  make_policy):
    default_id = make_policy("Default", is_default=True)
    tid = make_target()
    aid = catalog.create_account(conn, "admin", tid)  # no policy set
    account = catalog.get_account(conn, aid)
    assert polmod.policy_for_account(conn, account)["id"] == default_id


# --- policy checks ----------------------------------------------------------

def _codes(conn, account_id):
    account = catalog.get_account(conn, account_id)
    return [f["code"] for f in polmod.check_account(conn, account, TODAY)]


def test_healthy_account_has_no_findings(conn, healthy):
    assert _codes(conn, healthy["account_id"]) == []


def test_mfa_missing_finding(conn, healthy):
    catalog.update_account(conn, healthy["account_id"], mfa_enabled=False)
    assert "mfa_missing" in _codes(conn, healthy["account_id"])


def test_shared_account_finding(conn, healthy):
    catalog.update_account(conn, healthy["account_id"], shared=True)
    assert "shared_account" in _codes(conn, healthy["account_id"])


def test_no_owner_custodian_vault_findings(conn, healthy):
    catalog.update_account(conn, healthy["account_id"], owner="",
                           custodian="", vault_reference="")
    codes = _codes(conn, healthy["account_id"])
    assert {"no_owner", "no_custodian", "no_vault_reference"} <= set(codes)


def test_rotation_overdue_and_never(conn, make_target, make_policy):
    make_policy(is_default=True, rotation_max_age_days=90)
    tid = make_target()
    old = catalog.create_account(
        conn, "old", tid, owner="o", custodian="c", mfa_enabled=True,
        vault_reference="vault://x/old", last_rotated_date="2026-01-01",
        last_used_date=TODAY)
    never = catalog.create_account(
        conn, "never", tid, owner="o", custodian="c", mfa_enabled=True,
        vault_reference="vault://x/never", last_used_date=TODAY)
    assert "rotation_overdue" in _codes(conn, old)
    assert "rotation_never" in _codes(conn, never)


def test_rotation_limit_is_stricter_of_account_and_policy(
        conn, make_target, make_policy):
    make_policy(is_default=True, rotation_max_age_days=30)
    tid = make_target()
    aid = catalog.create_account(
        conn, "admin", tid, owner="o", custodian="c", mfa_enabled=True,
        vault_reference="vault://x/a", rotation_interval_days=90,
        last_rotated_date="2026-11-01", last_used_date=TODAY)  # 48 days
    assert "rotation_overdue" in _codes(conn, aid)


def test_dormant_finding(conn, make_target, make_policy):
    make_policy(is_default=True, dormant_days=90)
    tid = make_target()
    aid = catalog.create_account(
        conn, "sleepy", tid, owner="o", custodian="c", mfa_enabled=True,
        vault_reference="vault://x/s", last_rotated_date=TODAY,
        last_used_date="2026-01-01")
    assert "dormant_account" in _codes(conn, aid)


def test_weak_policy_findings(conn, make_target):
    weak = polmod.create_policy(
        conn, "Weak", mfa_required=False, approval_required=False,
        max_session_minutes=720, recording_required=False)
    tid = make_target()
    aid = catalog.create_account(
        conn, "admin", tid, policy_id=weak, owner="o", custodian="c",
        vault_reference="vault://x/a", last_rotated_date=TODAY,
        last_used_date=TODAY)
    codes = _codes(conn, aid)
    assert "approval_not_required" in codes
    assert "session_too_long" in codes
    assert "recording_not_required" in codes
    assert "mfa_missing" not in codes  # policy does not require it


def test_retired_target_active_account_finding(conn, healthy):
    catalog.update_target_status(conn, healthy["target_id"], "retired")
    assert "disabled_target_active_account" in _codes(
        conn, healthy["account_id"])


def test_disabled_account_has_no_findings(conn, make_target):
    tid = make_target()
    aid = catalog.create_account(conn, "gone", tid, status="disabled")
    assert _codes(conn, aid) == []


def test_break_glass_recent_use_finding(conn, make_target, make_policy):
    make_policy(is_default=True)
    tid = make_target()
    aid = catalog.create_account(
        conn, "breakglass01", tid, account_type="break_glass", owner="o",
        custodian="c", mfa_enabled=True, vault_reference="vault://x/bg",
        last_rotated_date=TODAY, last_used_date="2026-12-15")
    assert "break_glass_used_recently" in _codes(conn, aid)


def test_service_shared_finding(conn, make_target, make_policy):
    make_policy(is_default=True, allow_shared=True)
    tid = make_target()
    aid = catalog.create_account(
        conn, "svc-backup", tid, account_type="service", shared=True,
        owner="o", custodian="c", mfa_enabled=True,
        vault_reference="vault://x/svc", last_rotated_date=TODAY,
        last_used_date=TODAY)
    codes = _codes(conn, aid)
    assert "service_interactive" in codes
    assert "shared_account" not in codes  # policy allows sharing


def test_findings_sorted_by_severity(conn, make_target, make_policy):
    make_policy(is_default=True)
    tid = make_target()
    aid = catalog.create_account(conn, "bad", tid)  # everything wrong
    account = catalog.get_account(conn, aid)
    findings = polmod.check_account(conn, account, TODAY)
    order = {s: i for i, s in enumerate(polmod.SEVERITIES)}
    severities = [order[f["severity"]] for f in findings]
    assert severities == sorted(severities)
    assert findings[0]["code"] == "mfa_missing"


# --- risk scoring -----------------------------------------------------------

def test_risk_score_healthy_vs_bad(conn, healthy, make_target):
    good = catalog.get_account(conn, healthy["account_id"])
    good_risk = polmod.risk_score(conn, good, TODAY)
    tid = make_target("OTHER")
    bad_id = catalog.create_account(
        conn, "administrator", tid, account_type="domain_admin",
        shared=True, last_rotated_date="2025-01-01",
        last_used_date="2025-06-01")
    bad = catalog.get_account(conn, bad_id)
    bad_risk = polmod.risk_score(conn, bad, TODAY)
    assert bad_risk > good_risk
    assert bad_risk == 100  # capped
    assert polmod.risk_band(bad_risk) == "critical"


@pytest.mark.parametrize("score,band", [(100, "critical"), (75, "critical"),
                                        (74, "high"), (55, "high"),
                                        (54, "medium"), (35, "medium"),
                                        (34, "low"), (0, "low")])
def test_risk_bands(score, band):
    assert polmod.risk_band(score) == band


def test_disabled_account_risk_capped(conn, make_target):
    tid = make_target()
    aid = catalog.create_account(conn, "gone", tid,
                                 account_type="domain_admin",
                                 status="disabled")
    account = catalog.get_account(conn, aid)
    assert polmod.risk_score(conn, account, TODAY) <= 15


def test_next_rotation_due(conn, healthy):
    account = catalog.get_account(conn, healthy["account_id"])
    assert polmod.next_rotation_due(account) == "2027-03-10"


def test_all_assessments_sorted_by_risk(demo_conn):
    assessments = polmod.all_assessments(demo_conn, TODAY)
    risks = [a["risk"] for a in assessments]
    assert risks == sorted(risks, reverse=True)
    assert assessments[0]["account"]["username"] in (
        "administrator", "admin.old", "hradmin")
