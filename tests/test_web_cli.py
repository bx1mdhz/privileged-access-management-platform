import os

import pytest

import app as appmod
import cli
import db as dbmod
import demo_data
from conftest import TODAY


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "web.db")
    monkeypatch.setattr(dbmod, "DEFAULT_DB", db_path)
    conn = dbmod.get_db(db_path)
    demo_data.load_demo(conn, TODAY)
    conn.close()
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as test_client:
        yield test_client


@pytest.mark.parametrize("path", [
    "/", "/targets", "/accounts", "/policies", "/requests", "/sessions",
    "/rotation", "/tasks", "/reports", "/history",
    "/targets/1", "/accounts/1", "/policies/1", "/requests/1",
])
def test_pages_load(client, path):
    response = client.get(path)
    assert response.status_code == 200


def test_dashboard_shows_health_and_signature(client):
    body = client.get("/").get_data(as_text=True)
    assert "Platform health" in body
    assert "signature.svg" in body
    assert "KADIM Mohamed" in body
    assert "no real secret is stored" in body


def test_no_password_field_anywhere(client):
    for path in ("/accounts", "/targets/1", "/accounts/1", "/requests"):
        body = client.get(path).get_data(as_text=True).lower()
        assert 'type="password"' not in body
        assert 'name="password"' not in body


def test_accounts_page_lists_demo(client):
    body = client.get("/accounts").get_data(as_text=True)
    assert "da.m.kadim" in body
    assert "breakglass01" in body
    assert "vault://prod/dc/da.m.kadim" in body


def test_account_filters(client):
    body = client.get("/accounts?shared=1").get_data(as_text=True)
    assert "administrator" in body
    assert "da.m.kadim" not in body
    body = client.get("/accounts?q=breakglass").get_data(as_text=True)
    assert "breakglass01" in body


def test_create_target_and_account_via_web(client):
    response = client.post("/targets", data={
        "name": "NEW-SERVER", "target_type": "server",
        "criticality": "high", "owner": "IT Manager"})
    assert response.status_code == 302
    body = client.get("/targets").get_data(as_text=True)
    assert "NEW-SERVER" in body
    response = client.post("/accounts", data={
        "username": "admin.new", "target_id": "1",
        "account_type": "local_admin", "owner": "IT Manager",
        "vault_reference": "vault://prod/new/admin", "mfa_enabled": "on"})
    assert response.status_code == 302
    assert "admin.new" in client.get("/accounts").get_data(as_text=True)


def test_web_rejects_secret_in_reference(client):
    response = client.post("/accounts", data={
        "username": "bad", "target_id": "1",
        "vault_reference": "password=hunter2"})
    assert response.status_code == 200  # form re-shown with error
    assert "real secret" in response.get_data(as_text=True)


def test_request_approve_start_flow_via_web(client):
    # account 1 = da.m.kadim on DC-AGADIR-01
    response = client.post("/requests", data={
        "account_id": "1", "requester": "Jane Doe",
        "reason": "Patch the domain controller", "requested_minutes": "60"})
    assert response.status_code == 302
    body = client.get("/requests?status=pending").get_data(as_text=True)
    assert "Jane Doe" in body
    # find the new request id from the pending list link
    import re
    request_id = max(int(i) for i in re.findall(r"/requests/(\d+)", body))
    # self-approval is refused
    response = client.post(f"/requests/{request_id}", data={
        "action": "approve", "approver": "Jane Doe"})
    assert "separation of duties" in response.get_data(as_text=True)
    response = client.post(f"/requests/{request_id}", data={
        "action": "approve", "approver": "IT Manager"})
    assert response.status_code == 302
    response = client.post(f"/requests/{request_id}", data={
        "action": "start", "source_ip": "10.10.4.25"})
    assert response.status_code == 302
    body = client.get("/sessions?status=active").get_data(as_text=True)
    assert "Jane Doe" in body


def test_demo_reload_via_web(client):
    response = client.post("/demo")
    assert response.status_code == 302
    assert client.get("/").status_code == 200


def test_reports_downloads(client):
    md = client.get("/reports/report.md")
    assert md.status_code == 200
    assert "Privileged Access Management Report" in md.get_data(
        as_text=True)
    for kind in ("accounts", "findings", "requests", "sessions", "tasks"):
        response = client.get(f"/reports/{kind}.csv")
        assert response.status_code == 200
        assert response.mimetype == "text/csv"
    assert client.get("/reports/nope.csv").status_code == 404


def test_404_page(client):
    assert client.get("/accounts/99999").status_code == 404
    assert client.get("/targets/99999").status_code == 404
    assert client.get("/requests/99999").status_code == 404


def test_generate_tasks_via_web(client):
    response = client.post("/tasks", data={"action": "generate"})
    assert response.status_code == 302
    assert client.get("/tasks").status_code == 200


def test_rotation_page_shows_overdue(client):
    body = client.get("/rotation").get_data(as_text=True)
    assert "overdue" in body
    assert "hradmin" in body


# --- CLI --------------------------------------------------------------------

@pytest.fixture()
def cli_db(tmp_path):
    return str(tmp_path / "cli.db")


def test_cli_demo_and_summary(cli_db, capsys):
    assert cli.main(["--db", cli_db, "demo"]) == 0
    assert cli.main(["--db", cli_db, "summary"]) == 0
    out = capsys.readouterr().out
    assert "Platform health:" in out
    assert "Highest-risk accounts:" in out


@pytest.mark.parametrize("command", [
    ["accounts"], ["targets"], ["checks"], ["requests"], ["sessions"],
    ["rotation-due"], ["tasks"], ["report"], ["export", "accounts"],
    ["export", "findings"], ["generate-tasks"],
])
def test_cli_read_commands(cli_db, command, capsys):
    cli.main(["--db", cli_db, "demo"])
    capsys.readouterr()
    assert cli.main(["--db", cli_db] + command) == 0
    assert capsys.readouterr().out.strip()


def test_cli_full_workflow(cli_db, capsys):
    assert cli.main(["--db", cli_db, "add-target", "DC-01",
                     "--type", "domain_controller",
                     "--criticality", "critical"]) == 0
    assert cli.main(["--db", cli_db, "add-account", "da.jane", "1",
                     "--type", "domain_admin", "--mfa",
                     "--vault-reference", "vault://prod/dc/da.jane"]) == 0
    assert cli.main(["--db", cli_db, "request", "1", "Jane Doe",
                     "Patch the domain controller",
                     "--minutes", "60"]) == 0
    # no policy exists, so the request is pending and needs approval
    assert cli.main(["--db", cli_db, "approve", "1", "IT Manager"]) == 0
    assert cli.main(["--db", cli_db, "start-session", "1"]) == 0
    assert cli.main(["--db", cli_db, "end-session", "1"]) == 0
    assert cli.main(["--db", cli_db, "rotate", "1", "--verified"]) == 0
    out = capsys.readouterr().out
    assert "approved" in out


def test_cli_error_returns_1(cli_db, capsys):
    assert cli.main(["--db", cli_db, "approve", "999", "Boss"]) == 1
    assert "Error:" in capsys.readouterr().err


def test_app_runs_on_port_3131():
    source = open(os.path.join(os.path.dirname(__file__), "..",
                               "app.py")).read()
    assert "port=3131" in source
