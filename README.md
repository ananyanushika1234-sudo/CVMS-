# CVMS / Vulnerability Control

A six-table academic Cyber Vulnerability Management System (CVMS) built with **Oracle Database**, **Python Flask** (raw parameterized SQL, no ORM), **NVD REST API v2.0** ingestion, and a **100% native HTML, CSS, SVG, and vanilla JavaScript** frontend (zero third-party UI frameworks or JS libraries).

For a rule-by-rule breakdown against the DBMS Mini-Project guidelines, see [COMPLIANCE.md](COMPLIANCE.md).

---

## Windows classroom demo with Oracle XE 11g

On the configured laptop, double-click **run-demo.cmd** and open http://127.0.0.1:5000/.
The sidebar should show **Oracle Database**. Follow the [presentation guide](DEMO.md).

For first-time setup on this Windows configuration, start the local XE service and listener.
Use 32-bit Oracle XE 11g with SQL*Plus and OCI on PATH, Python 3.12 (32-bit),
the Python launcher and local Oracle administrator rights. Run **install-xe.cmd**.
It prepares a separate environment, creates the dedicated `CVMS_LAB` schema,
loads the sample records into an empty schema and checks the database objects.
The installer never resets an existing account. A new installation requires an unused account name.
The app connects as `CVMS_LAB` on `127.0.0.1:1521/XE`, using the matching 32-bit Oracle client.
Keep the generated `.cvms-xe-password` file private. Exclude it, virtual environments and
local database files from any submission archive. Use Ctrl+C in the launcher to stop the server.

The application and tests require Oracle. Run the tests against the classroom schema
when nobody is editing the demo. Each test loads the sample rows in a private transaction
and rolls it back on exit, so changes are never committed to the classroom data.
Run the Windows tests with `.venv-xe\Scripts\python.exe -X utf8 -m unittest discover -s tests -v`.

## Linux quick start with Oracle Database Free

**Prerequisites:** Python 3.10+ and Oracle Database Free (e.g. Oracle 23ai Free with `FREEPDB1` listening on `127.0.0.1:1521` and `sqlplus` available).

### 1. Install dependencies & initialize Oracle schema
```bash
./install.sh
```
`install.sh`:
* Creates `.venv` and installs `requirements.txt` (`Flask` and `oracledb`).
* Creates the Oracle schema user **`team`** (password **`team123`**) on `FREEPDB1`.
* Executes `sql/install_schema.sql`, `sql/triggers.sql`, `sql/demo_data.sql`, `sql/validate_demo.sql`, `sql/validate_triggers.sql`, and `sql/reports.sql`.
* Runs the unit test suite.

*(Pass `./install.sh --reset` to drop and recreate the `team` schema from scratch.)*

### 2. Run the application
```bash
./run.sh
```
Or directly using Python (defaults to Oracle `team` / `team123` on `127.0.0.1:1521/FREEPDB1`):
```bash
.venv/bin/python app.py
```
Open **http://127.0.0.1:5000**.

You can override connection settings via environment variables if needed:
```bash
export CVMS_DB=oracle
export CVMS_ORACLE_THICK=0
export CVMS_ORACLE_USER=team
export CVMS_ORACLE_PASSWORD=team123
export CVMS_ORACLE_DSN=127.0.0.1:1521/FREEPDB1
```

---

## Six-Table Relational Schema

| Table | Purpose |
|---|---|
| `ASSET` | Registered devices (`asset_id`, `asset_name`, `asset_type`) |
| `SOFTWARE` | Normalized vendor & product catalogue (`software_id`, `vendor`, `product_name`) |
| `ASSET_SOFTWARE` | Installed software versions per asset (`installation_id`, `asset_id`, `software_id`, `installed_version`) |
| `VULNERABILITY` | CVE/local entries (`vulnerability_id`, `reference_code`, `title`, `severity`, `cvss_score`) |
| `FINDING` | Asset–vulnerability pairs (`finding_id`, `asset_id`, `vulnerability_id`, `found_on`, `status`, `priority`, `updated_on`) |
| `REMEDIATION` | Mitigation action history (`remediation_id`, `finding_id`, `action_note`, `action_date`) |

All 5 relationships are binary. See [Chen ER Diagram](docs/CVMS-6-Table-Chen-ERD.pdf) and [Relational Schema](docs/CVMS.svg).

---

## Four Database Triggers (`sql/triggers.sql`)

1. **`trg_cvss_severity`** — Maps CVSS v3.x/v4.0 score: `0` NONE, `0.1–3.9` LOW, `4.0–6.9` MEDIUM, `7.0–8.9` HIGH, `9.0–10` CRITICAL.
2. **`trg_finding_priority`** — Sets finding priority to `URGENT` when linked CVSS ≥ 9.0, else `NORMAL`, and updates `updated_on`.
3. **`trg_refresh_priority`** — Updates linked finding priorities whenever a vulnerability's `cvss_score` is updated.
4. **`trg_remediation_progress`** — Moves an `OPEN` finding to `IN_PROGRESS` when a remediation note is recorded (resolution to `RESOLVED` is manual).

---

## Live NVD Import Pipeline

`NVD REST API v2.0 (HTTPS JSON) → importer.py (normalize & format) → db.py (parameterized SQL INSERT/UPDATE) → Oracle triggers → dashboard`

* Enter **`CVE-2024-3094`** in **CVE catalogue** and click **Fetch and import**, or leave blank to fetch up to 30 recently published scored CVEs.
* Duplicate `reference_code` rows update in place without duplicating records; unscored or rejected CVEs are skipped.

---

## Run Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
