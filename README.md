# Privileged Access Management Platform

A full offline platform to govern privileged access in your own
organisation: privileged-account **vault inventory**, targets/systems,
**access requests with approvals**, **just-in-time sessions**, password
**rotation scheduling**, **session-recording review**, policy checks,
risk scoring, remediation tasks and reports.

> **Metadata only — no real secret is ever stored.** There is no
> password column in the database and no password field in the UI. An
> account keeps only a vault *reference* (where the secret lives in your
> real vault, e.g. `vault://prod/dc/da.m.kadim`) and an optional hex
> secret *fingerprint* (a hash prefix to detect change). The tool never
> connects to a target and never grants real access; it records and
> checks the governance around privileged accounts. Everything is
> stored locally in SQLite; no network calls.

By **KADIM Mohamed**.

## Why

Most breaches abuse privileged accounts: a shared `administrator`
password nobody rotated for a year, a former contractor's dormant admin
account, a database `sa` account without MFA, emergency access nobody
reviewed afterwards. This platform makes those gaps visible and gives
them an owner and a due date:

- **Vault inventory** — every privileged account, its target, owner,
  custodian, vault reference, MFA/shared flags and rotation state.
- **Just-in-time workflow** — request → approval (separation of duties:
  you cannot approve your own request) → time-boxed session → recording
  review. Approvals expire after 24 hours; sessions that run past
  their planned end are flagged as overruns.
- **Break-glass handling** — emergency requests need a detailed reason
  and automatically create a post-review remediation task.
- **14 policy checks** per account (MFA missing, no approval required,
  session too long, rotation overdue/never, dormant, shared, no owner,
  no custodian, no vault reference, recording not required, account on
  a retired target, break-glass used recently, interactive service
  account) rolled into a 0–100 **risk score** per account and a
  **platform health score**.
- **Rotation schedule** — next due date per account, overdue list,
  rotation history including failed rotations.
- **Remediation tasks** generated from findings (deduplicated), with
  severity, assignee and due dates.

## Features

- **Targets** — servers, domain controllers, databases, network
  devices, cloud accounts, applications… with environment, criticality,
  owner, location, status; search + filters; detail page with its
  accounts and risk.
- **Privileged accounts** — type (domain admin, root, service,
  break-glass…), policy, owner/custodian, vault reference, fingerprint,
  MFA, shared, status, rotation interval, last rotated/used; filters
  for shared and MFA-missing; detail page with findings, rotation
  history, sessions and tasks.
- **Access policies** — MFA required, approval required, max session
  minutes, rotation max age, dormant threshold, allow shared, recording
  required; one default policy; per-account override.
- **Requests & approvals** — standard / break-glass / emergency /
  vendor, ticket reference, requested minutes capped by policy,
  auto-approval only when the policy does not require approval,
  approve/reject/cancel, 24-hour approval expiry.
- **Sessions** — start from an approved request, planned end,
  duration, overrun flag, terminate, overdue-active warning, source IP.
- **Recordings** — storage reference + checksum fingerprint + size
  (metadata only), review workflow (pending → approved/flagged),
  sessions missing a required recording are flagged.
- **Rotation** — schedule sorted by due date, record rotations
  (automatic/manual/break-glass reset, success/failed, verified),
  fingerprint updated on success.
- **Tasks** — generate from findings, manual tasks, status workflow
  (open → in progress → done / accepted risk), overdue highlighting.
- **Reports** — full Markdown report plus CSV exports for accounts,
  findings, requests, sessions and tasks. Audit history page.

## Run

```bash
pip install -r requirements.txt
python3 app.py            # web UI on http://127.0.0.1:3131
```

Click **Load DEMO data** for a fictional estate (Atlas IT Services,
Agadir) with healthy Tier-0 accounts and realistic problems: a shared
ERP administrator with no MFA and 210-day-old secret, a dormant
contractor account, a weak legacy policy, a session overrun, a missing
recording and a flagged break-glass review.

## CLI

```bash
python3 cli.py demo            # load demo data
python3 cli.py summary         # health score + key counts + top risks
python3 cli.py accounts        # inventory with risk scores
python3 cli.py targets
python3 cli.py checks          # all policy findings
python3 cli.py requests --status pending
python3 cli.py sessions
python3 cli.py rotation-due
python3 cli.py tasks
python3 cli.py generate-tasks  # remediation tasks from findings
python3 cli.py report > pam-report.md
python3 cli.py export accounts # or findings|requests|sessions|tasks
python3 cli.py add-target "DC-01" --type domain_controller --criticality critical
python3 cli.py add-account da.jdoe 1 --type domain_admin --mfa \
    --vault-reference vault://prod/dc/da.jdoe
python3 cli.py request 1 "Jane Doe" "Patch the domain controller" --minutes 120
python3 cli.py approve 1 "IT Manager"
python3 cli.py start-session 1
python3 cli.py end-session 1
python3 cli.py rotate 1 --verified
```

Set `PAM_DB=/path/to.db` (or `--db`) to use a different SQLite file.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests/ -q
```

## Project layout

| File | Purpose |
|---|---|
| `db.py` | SQLite schema (no secret columns), audit log |
| `catalog.py` | Targets + privileged-account inventory, reference/fingerprint validation |
| `policies.py` | Access policies, 14 policy checks, risk scoring |
| `workflow.py` | Requests/approvals, JIT sessions, rotation, recordings, tasks |
| `compliance.py` | Platform health score, dashboard metrics, activity window |
| `reports.py` | Findings, Markdown report, CSV exports |
| `demo_data.py` | Fictional Atlas IT Services demo estate |
| `app.py` | Flask web UI on port 3131 |
| `cli.py` | Command-line interface |

## Safety notes

- Defensive governance tool for **your own** organisation only.
- Never type a real password into any field — references that look like
  they contain a secret (`password=…`, private keys, …) are rejected,
  and fingerprints must be hex hash prefixes.
- Keep the real secrets in a real vault (e.g. your PAM product /
  password manager); this platform tracks the governance around them.

## License

MIT — Copyright (c) 2026 KADIM Mohamed.
