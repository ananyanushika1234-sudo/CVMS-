# DBMS Mini-Project Compliance & Evaluation Guide

This document maps every requirement from the **DBMS Mini-Project Do's and Don'ts** guidelines directly to the files, SQL scripts, triggers, and routes in this repository.

---

## 1. Backend Database (Mandatory: MySQL or Oracle)

* **Requirement:** MySQL or Oracle must be used as the backend database.
* **Implementation:**
  * The application and integration suite use Oracle via `python-oracledb`. Each test rolls back its own transaction.
  * Windows lab setup uses `install-xe.cmd` and `run-demo.cmd` with 32-bit Python and Oracle XE 11g in Thick mode. The dedicated account is `CVMS_LAB`. See [presentation guide](DEMO.md).
  * Linux Oracle Free connection (`db.py` and `run.sh`, Thin mode by default):
    * **User:** `team`
    * **Password:** `team123`
    * **DSN:** `127.0.0.1:1521/FREEPDB1`
  * Setup automated via `./install.sh`, which creates the Oracle user `team`, loads `sql/install_schema.sql`, `sql/triggers.sql`, `sql/demo_data.sql`, and validates them with `sql/validate_demo.sql` and `sql/validate_triggers.sql`.

---

## 2. Frontend Rules (HTML, CSS, JavaScript Only — Zero UI Frameworks)

* **Requirement:** Develop the frontend independently using HTML, CSS, and JavaScript. UI frameworks, pre-built admin dashboards/templates, and third-party UI/component libraries (`React.js`, `Angular`, `Vue.js`, `Next.js`, `Bootstrap`, `Tailwind CSS`, `Material UI`, `jQuery UI`, `Flutter`, `React Native`, `Django`, or any other third-party UI framework or component library) are not permitted.
* **Implementation:**
  * **CSS (`static/style.css`):** Handwritten custom CSS using CSS variables, Flexbox, and CSS Grid. No Bootstrap, Tailwind, or external UI themes.
  * **JavaScript (`static/cvms.js`):** Handwritten vanilla JavaScript only:
    * `CVMS.renderBarChart(...)` renders stacked and grouped bar charts on native HTML5 `<canvas>` 2D.
    * `CVMS.renderTopology(...)` renders the interactive asset–software–CVE network graph using native `<svg>` DOM elements with drag, zoom, and pan.
    * Zero Chart.js, D3.js, jQuery, or third-party JS libraries.
  * **Icons (`templates/_icons.html`):** Handwritten inline `<svg>` macro (`icon(name)`), with zero external icon libraries (no Lucide/FontAwesome).
  * **Automated check:** `tests/test_app.py::test_no_third_party_ui_libraries_in_templates` asserts that none of the rendered pages reference `vendor/`, `chart.umd`, `d3.min`, `lucide`, `bootstrap`, or `tailwind`.

---

## 3. SQL-Only Database Operations (No ORM)

* **Requirement:** All database operations must be performed using SQL queries.
* **Implementation:**
  * `db.py` (`rows()`, `execute()`, `next_id()`, `add()`, `remove_*()`, `import_cves()`) and `app.py` execute parameterized SQL queries directly using DB-API cursors (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `JOIN`).
  * No ORM (no SQLAlchemy, no Django ORM).

---

## 4. Full CRUD Operations (`INSERT`, `UPDATE`, `DELETE`, `SELECT`)

* **Requirement:** Implement all CRUD operations across the application.
* **Implementation:**
  * **SELECT:** Dashboard/pages load all 6 tables (`load_context()`). The three live `JOIN` queries in `architecture_page()` are also available in `sql/reports.sql`.
  * **INSERT:**
    * `POST /add/asset`, `POST /add/software`, `POST /add/asset_software`, `POST /add/vulnerability`, `POST /add/finding`, `POST /add/remediation`
    * `POST /import` (NVD REST API v2.0 -> Python normalization -> parameterized `INSERT` / `UPDATE`)
  * **UPDATE:**
    * `POST /update/asset`, `POST /update/software`, `POST /update/asset_software`, `POST /update/vulnerability`, `POST /update/remediation`
    * `POST /status` (`UPDATE finding SET status=:status WHERE finding_id=:finding_id`)
  * **DELETE:**
    * `POST /delete/asset`, `POST /delete/software`, `POST /delete/asset_software`, `POST /delete/vulnerability`, `POST /delete/finding`, `POST /delete/remediation` (with foreign-key-safe cascading cleanup in `db.py`).

---

## 5. Six-Table Schema, Primary Keys, Foreign Keys & Constraints

Defined in `sql/install_schema.sql` (5 binary relationships):

| Table | Primary Key | Foreign Keys | Key Constraints |
|---|---|---|---|
| `ASSET` | `asset_id` | — | `NOT NULL`, `UNIQUE (asset_name)` |
| `SOFTWARE` | `software_id` | — | `NOT NULL`, `UNIQUE (vendor, product_name)` |
| `ASSET_SOFTWARE` | `installation_id` | `asset_id -> ASSET`, `software_id -> SOFTWARE` | `NOT NULL`, `UNIQUE (asset_id, software_id)` |
| `VULNERABILITY` | `vulnerability_id` | — | `NOT NULL`, `UNIQUE (reference_code)`, `CHECK (cvss_score BETWEEN 0 AND 10)`, `CHECK (severity IN ('NONE','LOW','MEDIUM','HIGH','CRITICAL'))` |
| `FINDING` | `finding_id` | `asset_id -> ASSET`, `vulnerability_id -> VULNERABILITY` | `NOT NULL`, `UNIQUE (asset_id, vulnerability_id)`, `CHECK (priority IN ('NORMAL','URGENT'))`, `CHECK (status IN ('OPEN','IN_PROGRESS','RESOLVED'))` |
| `REMEDIATION` | `remediation_id` | `finding_id -> FINDING` | `NOT NULL` |

---

## 6. Database Triggers (4 Implemented; Minimum 2 Required)

Defined in `sql/triggers.sql` (Oracle PL/SQL):

1. **`trg_cvss_severity`** (`BEFORE INSERT OR UPDATE OF cvss_score, severity ON vulnerability`): Maps `cvss_score` to `NONE` (`0`), `LOW` (`0.1–3.9`), `MEDIUM` (`4.0–6.9`), `HIGH` (`7.0–8.9`), or `CRITICAL` (`9.0–10.0`).
2. **`trg_finding_priority`** (`BEFORE INSERT OR UPDATE ON finding`): Sets `priority = 'URGENT'` when the linked vulnerability's `cvss_score >= 9`, otherwise `'NORMAL'`, and updates `updated_on := SYSDATE`.
3. **`trg_refresh_priority`** (`AFTER UPDATE OF cvss_score ON vulnerability`): Automatically recalculates `priority` on all linked `finding` rows whenever a vulnerability's CVSS score changes.
4. **`trg_remediation_progress`** (`AFTER INSERT ON remediation`): Automatically transitions an `'OPEN'` finding to `'IN_PROGRESS'` when a remediation action note is logged.

---

## 7. Input Validation & Error Handling

* `app.py`:
  * `value(name, limit)` enforces non-empty strings within UTF-8 byte limits matching Oracle `VARCHAR2` column sizes.
  * `id_value(name)` validates positive integer IDs and returns a clean error message (`"Select a valid record."`).
  * `score_value(name)` enforces `0.0 <= cvss_score <= 10.0`.
  * `status` validated against `("OPEN", "IN_PROGRESS", "RESOLVED")`.
  * `importer.py::fetch_cves()` validates `CVE-YYYY-NNNN...` regex, skips rejected/unscored NVD records, and truncates titles cleanly to 200 UTF-8 bytes.
  * `local_posts()` validates `Origin` header on `POST` requests; all route handlers catch `ValueError` and database errors cleanly via `flash(..., "error")`.

---

## 8. Quick Viva / Demo Flow

1. Open **Overview** (`/`) — inspect KPIs, stacked status chart, and interactive asset–software–CVE exposure graph.
2. In **CVE catalogue**, add a fictional local entry `LAB-101` with a score of 9.4. Oracle assigns `CRITICAL` severity.
3. Open **Asset findings** and link the Web Server to `LAB-101`. Oracle assigns `URGENT` priority.
4. Open **Remediation log** (`/remediation`) — log an action note for that `OPEN` finding (shows `trg_remediation_progress` moving status to `IN_PROGRESS`), then return to **Asset findings** to mark it `RESOLVED`.
5. Update a CVE's CVSS score on **CVE catalogue** (e.g. `9.4 -> 5.0`) to demonstrate `trg_cvss_severity` + `trg_refresh_priority` updating linked finding priorities live.
6. Open **Schema & reports** (`/architecture`) to show the Chen ERD, Relational Schema, 4 triggers, and live `JOIN` reports.
