import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import catalog  # noqa: E402
import db as dbmod  # noqa: E402
import demo_data  # noqa: E402
import policies as polmod  # noqa: E402

TODAY = "2026-12-19"


@pytest.fixture()
def conn(tmp_path):
    connection = dbmod.get_db(str(tmp_path / "test.db"))
    yield connection
    connection.close()


@pytest.fixture()
def demo_conn(conn):
    demo_data.load_demo(conn, TODAY)
    return conn


@pytest.fixture()
def make_target(conn):
    def _make(name="ERP-SERVER", **kwargs):
        kwargs.setdefault("criticality", "critical")
        kwargs.setdefault("owner", "IT Manager")
        return catalog.create_target(conn, name, **kwargs)
    return _make


@pytest.fixture()
def make_policy(conn):
    def _make(name="Standard", **kwargs):
        return polmod.create_policy(conn, name, **kwargs)
    return _make


@pytest.fixture()
def healthy(conn, make_target, make_policy):
    """A fully compliant privileged account: MFA, vault reference,
    owner+custodian, fresh rotation, recently used, strict policy."""
    target_id = make_target()
    policy_id = make_policy(is_default=True)
    account_id = catalog.create_account(
        conn, "da.m.kadim", target_id, account_type="domain_admin",
        policy_id=policy_id, owner="Mohamed Kadim", custodian="Vault",
        vault_reference="vault://prod/erp/da.m.kadim",
        secret_fingerprint="a1b2c3d4e5f60718", mfa_enabled=True,
        rotation_interval_days=90, last_rotated_date="2026-12-10",
        last_used_date="2026-12-18")
    return {"target_id": target_id, "policy_id": policy_id,
            "account_id": account_id}
