# CVMS local frontend

CVMS shows Oracle 11g XE demo data through seven views. The snapshot and all SQL reports are read-only. The updated server supports changes to analyst records only. A running Python process keeps its loaded backend code when the browser reloads static files.

## Architecture

- `frontend/server.py` serves the UI and JSON from `127.0.0.1` using the Python standard library. It checks a single local Host header against the configured port and sends a restrictive content security policy, frame denial and no-store API responses.
- `frontend/analyst_store.py` handles single-row analyst changes through SQL*Plus. The operation determines the SQL statement. Text travels as UTF-8 hex and numeric IDs must match the route pattern. Each block checks the affected row count before committing. SQL errors cause rollback.
- `frontend/oracle_reader.py`: Connects to the running Oracle 11g XE container via `docker exec -i <container> sh` and `sqlplus -s -L /nolog`. Credentials (`$APP_USER` and `$APP_USER_PASSWORD`) expand only inside the container shell. Host `.env` files are never read, no Oracle Instant Client is required on the host, and no secrets are logged, stored in source, or sent to the browser. Every query runs inside `SET TRANSACTION READ ONLY;` and ends with `ROLLBACK;`.
- `frontend/static/index.html`, `styles.css`, `app.js`: Vanilla HTML, CSS, and ES2020 JavaScript with no external fonts, scripts, CDNs, or build step. Uses the dark surface ladder, hairline borders, typography scale, and restrained lavender-blue accent from `DESIGN.md`, adjusted where needed to meet WCAG AA contrast ratios.

## Prerequisites

- Python 3 (standard library only; no `pip install` needed).
- Docker Desktop / Engine running with the existing `cvms-oracle-1` container healthy (started previously with `docker compose up -d --wait oracle`).

## Verify Oracle Connectivity Without Starting the Server

From the repository root in PowerShell:

```powershell
python frontend/server.py --check
```

This runs one read-only snapshot query against `cvms-oracle-1` and prints the live row-count summary as JSON without opening a network port.

## Start the Local Frontend

When you are ready to browse the UI, run from the repository root:

```powershell
python frontend/server.py
```

Open `http://127.0.0.1:8765` in your browser. Press `Ctrl+C` in the terminal to stop it.

Optional flags:

- `--port 8766`: Bind to a different loopback port.
- `--container <name>`: Target a different Oracle container name (defaults to `cvms-oracle-1`, also configurable via `CVMS_ORACLE_CONTAINER`).

## Available Views

- **Overview (`#overview`)**: Live portfolio counts from Oracle, stored severity distribution (keeping missing severity in `UNSCORED`), active unresolved findings, ranked asset exposure from `V_ASSET_RISK_SUMMARY`, and latest import run accounting.
- **Vulnerabilities (`#cves`)**: Searchable, filterable, sortable table of NVD CVE records preserving `NULL` CVSS scores explicitly. Clicking a CVE opens a slide-over detail drawer with full description CLOB, CVSS source/version, revision SHA-256, linked findings, projected `VULN_SOFTWARE` criteria, original `APPLICABILITY_CONFIG` JSON CLOBs, and `VULN_REFERENCE` links with tags.
- **Assets (`#assets`)**: Fictional Northbridge Research inventory (`192.0.2.0/24` documentation IPs) keeping empty assets visible. Detail drawer lists recorded software installations, findings, and tasks.
- **Findings (`#findings`)**: Displays lifecycle `status` separately from `verification_status`. Detail drawer shows immutable `FINDING_EVIDENCE` rows (`source_locator`, `inventory_snapshot`, `disposition`, reviewer, explanation).
- **Remediation (`#remediation`)**: Analyst workload from `V_ANALYST_WORKLOAD` (including unassigned analysts), task ledger from `V_REMEDIATION_SUMMARY` with overdue detection, and `REMEDIATION_HISTORY` audit events. Task writes remain disabled here; use Oracle PL/SQL (`assign_analyst`, `update_remediation_status`) in SQL*Plus.
- **Import Audit (`#imports`)**: `IMPORT_RUN` reconciliation (retrieved, accepted, rejected, applied), `IMPORT_REJECT` reasons, and registered `DATA_SOURCE` entries.
- **SQL Reports (`#reports`)**: Live read-only runner for all 5 required views (`V_CRITICAL_VULNERABILITIES`, `V_UNRESOLVED_VULNERABILITIES`, `V_REMEDIATION_SUMMARY`, `V_ASSET_RISK_SUMMARY`, `V_ANALYST_WORKLOAD`) and all 20 queries from `sql/05_queries/`. Parameterized reports (`r02`, `r05`, `r07`) validate inputs against strict allowlist patterns before executing server-side.

CSV export buttons generate downloadable CSV files locally in the browser from the currently displayed rows, neutralizing formula prefixes (`=`, `+`, `-`, `@`).

## Analyst workflow and limits

Open **Remediation** to read analyst names, emails, specializations and workload. **Add analyst** and **Edit** accept a required name and email (up to 150 characters each) and an optional specialization (100 characters). Email is stored in lowercase. **Delete** opens a confirmation naming the analyst and email. Cancel or Escape dismisses it before submission. The server requires the matching ID and email and refuses deletion if tasks, evidence or history reference the analyst. No related records are removed. Successful changes reload the snapshot.

The controls appear only if the server advertises `analyst_crud` in the report catalog and the snapshot is current. An older server shows a read-only message. The read-only server on port 8766 was used for browser checks. A disposable analyst was created, updated and deleted on the local demo, and its removal was verified. Test writes only after review in a disposable database. A timeout can leave the outcome unknown, so refresh before retrying.

There is no authentication or per-user authorization. Use a trusted local machine. Updates use the analyst ID and can overwrite another local edit. CVEs, assets, installations, findings, evidence, tasks and imports remain read-only here.

## HTTP endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Server mode, either legacy `read-only` or updated `analyst-crud` |
| GET | `/api/snapshot` | Read-only snapshot including the analyst directory |
| GET | `/api/reports` | Report catalog and analyst capability |
| GET | `/api/reports/<id>` | Run one allowlisted query with validated parameters |
| POST | `/api/analysts` | Create with analyst_name, email and specialization |
| PUT | `/api/analysts/<id>` | Replace those three fields |
| DELETE | `/api/analysts/<id>` | Delete one unreferenced analyst with matching confirm_email |

Writes require a matching local Origin, `X-CVMS-Request: analyst`, and `application/json` with a single length of 1 to 4096 bytes. The server rejects cross-site fetch metadata and transfer encoding. It grants no cross-origin access. Invalid input returns 400, origin failures 403, conflicts 409 and unconfirmed database operations 503.

## Design and Accessibility Notes

- **Palette and surface ladder**: Canvas `#010102`, surfaces `#0d0e11` / `#15171c` / `#1d2027` / `#262a33`, hairline `#23252a`, primary text `#f7f8f8`, muted `#d0d6e0`, subtle `#9399a3` (verified >= 5.6:1 on surfaces 1 to 3 before writing CSS), primary CTA `#5360c7` with `#ffffff` text (adjusted from `#5e6ad2` because `#f7f8f8` on `#5e6ad2` measured `4.42:1`; final post-edit contrast check has not yet been re-run in a browser or script).
- **Theme**: Dark canvas follows `DESIGN.md` and matches a security vulnerability console; no light-mode toggle is included in this version.
- **Dials**: `ENERGY 1 / RHYTHM 2 / MOTION 1`. Hover transitions and drawer display respect `prefers-reduced-motion: reduce`.
- **Keyboard and screen readers**: Skip link, semantic landmarks (`header`, `nav`, `main`, `footer`), single `h1` per view, visible `:focus-visible` outlines, native `<button>` and `<a href>` elements, `aria-live` status announcements, `Escape` closes the detail drawer and mobile navigation sheet with focus restoration.
- **Navigation** uses a horizontal header at 74rem and above. Below that width, **Menu** opens the section links. **Refresh** rereads the snapshot. Wide tables scroll within their own regions.
- **Overview** shows named asset buttons with unresolved counts. Select an asset to inspect it or a populated severity bar to filter CVEs. **All CVEs** clears the CVE filters.
- **SQL Reports** uses one grouped selector above a full-width result table. **Previous** and **Next** step through the catalog. Changing a report or parameter clears stale results. **Run query** reads Oracle. **Export CSV** appears for nonempty results. **Retry query** reruns the selected report.

## Troubleshooting

- **"Oracle container is not running"**: Verify `docker ps` shows `cvms-oracle-1` as healthy. Do not reset volumes.
- **"Docker permission denied"**: Run in a terminal with permission to access the Docker Engine.
- **Empty `REMEDIATION_HISTORY` or zero `IMPORT_REJECT` rows**: Expected on the fresh demo dataset until task transitions run or an import rejects invalid records.
- **Different results on two ports**. Each Python process loads its own reader at startup. A browser refresh picks up static edits only. For a `V_SQL` declaration error, check which server loaded the corrected reader. In `run_report`, variable declarations must precede local helper definitions.

## Read-only verification checklist

1. Open the existing server and check that the snapshot loads. Confirm that all seven navigation links update the active section and document title.
2. Check the desktop header at 1280px and the Menu sheet at 768px and 375px. Test Tab, Enter, the skip link and Escape. Check that only wide table regions scroll sideways.
3. Open an asset, CVE and finding. Confirm Escape closes each drawer and returns focus. Test severity shortcuts, search, filters and clearing filters.
4. In Remediation, check the directory and server capability message. Leave all changes unsubmitted during read-only checks.
5. In SQL Reports, cycle through all 25 options and check both ends of Previous and Next. Run V_ASSET_RISK_SUMMARY and compare asset names and unresolved counts to the inventory. Check parameters for reports 2, 5 and 7 and the empty state for a zero-row report.
6. Check for console errors and stale exports after switching reports.
7. Confirm the active server mode at `/api/health` and compare it with the available analyst controls.
