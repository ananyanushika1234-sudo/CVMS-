# CVMS contributor handoff

## Get the demo

Use this repository and branch in place of the clone example in the [README](README.md).

```sh
git clone --branch cvms-demo --single-branch https://github.com/ananyanushika1234-sudo/CVMS-.git CVMS
cd CVMS
```

These steps describe the local implementation. The remote branch contents and a clean-clone setup have not been verified.

## Set up Oracle 11g XE

You need Git, Python 3, Docker with Compose v2 and support for Linux x86-64 containers. Run terminal commands from the project root.

1. Copy `.env.example` to `.env`. Set distinct local admin and application passwords as described in the README. Keep `.env` private and out of Git.
2. Run `docker compose up -d --wait oracle`, then `docker compose ps`. Check that Oracle is healthy and note its container name.
3. Follow [Windows and Linux showcase setup, steps 3–4](docs/showcase-setup.md#3-open-sqlplus-and-check-the-existing-database) to connect with SQL*Plus and inspect the schema. **Only on an empty schema**, run the installer and source seed, normalize and load the bundled five-CVE sample, then run the fictional inventory seed and showcase query. If the demo is already populated, skip installation and seeding. [Compose](compose.yaml) persists Oracle data in a named volume.

## Start the website

With Docker available on your PATH, run the read-only connection check, then start the server. Use `python3` or `py -3` if needed.

```sh
python frontend/server.py --check
python frontend/server.py
```

Open [CVMS](http://127.0.0.1:8765). If the container name differs from `cvms-oracle-1`, pass `--container NAME` to both commands. Use `--port 8766` if needed. The site binds to loopback and has **no authentication**. Keep it on a trusted local machine.

## What to show

- **Observed locally** — 5 archived CVEs, 8 fictional assets, 3 analysts, 2 findings and 2 tasks. Open an asset or finding to inspect its evidence. Codex reported all 5 views and 20 reports passed through the on-disk reader against the local Oracle demo. `V_ASSET_RISK_SUMMARY` returned 8 assets. Empty history and zero-row reports can be valid.
- **Analyst CRUD** — the current code supports adding, viewing, editing and deleting analysts under **Remediation**. Deletion requires confirmation and blocks linked records. All other domains and SQL reports are read-only in the UI. Older servers may show read-only mode. Check `/api/health` for `analyst-crud`. See the [frontend guide](docs/frontend-guide.md) for controls and endpoints.

## Coursework checks

- **Database and frontend** — the brief allows Oracle or MySQL. This project uses Oracle. Keep the frontend independently written in HTML, CSS and JavaScript without UI frameworks or templates. See [frontend/static](frontend/static).
- **SQL, constraints and triggers** — review [queries](sql/05_queries), [schema constraints](sql/00_schema) and [triggers](sql/08_triggers). The local database showed enabled primary, foreign, unique and check constraints and 14 valid, enabled triggers, including ID generation and status history. The requirement is at least two triggers.
- **Still to verify** — reads were exercised. A disposable analyst was created, updated and deleted on the local demo, and its removal was verified. Test the full workflow, duplicate emails, blocked deletes, error messages and trigger effects on a disposable database. Confirm the linked sample records and independent implementation meet the marking rubric.
- **Other brief requirements** — Do not use Django or third-party UI components. Use SQL for database operations, validate inputs and handle errors, provide meaningful sample records, and be ready to explain the design, queries, triggers and workflow.