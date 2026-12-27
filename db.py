"""Six-table database adapter: SQLite demo or explicit Oracle connection."""
import os
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TABLES = ("asset", "software", "vulnerability", "asset_software", "finding", "remediation")
IDS = dict(zip(TABLES, ("asset_id", "software_id", "vulnerability_id",
                        "installation_id", "finding_id", "remediation_id")))
MODE = os.getenv("CVMS_DB", "oracle").lower()
DB_PATH = os.getenv("CVMS_SQLITE", str(ROOT / "cvms-demo.db"))
ORACLE_USER = os.getenv("CVMS_ORACLE_USER", "team")
ORACLE_PASSWORD = os.getenv("CVMS_ORACLE_PASSWORD", "team123")
ORACLE_DSN = os.getenv("CVMS_ORACLE_DSN", "127.0.0.1:1521/FREEPDB1")

def connect():
    if MODE == "oracle":
        import oracledb
        return oracledb.connect(user=ORACLE_USER,
                                password=ORACLE_PASSWORD,
                                dsn=ORACLE_DSN)
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys=ON")
    return db

def initialize():
    if MODE == "oracle":
        import oracledb
        if os.getenv("CVMS_ORACLE_THICK", "0") == "1":
            lib = os.getenv("CVMS_ORACLE_CLIENT")
            oracledb.init_oracle_client(lib_dir=lib) if lib else oracledb.init_oracle_client()
        with connect() as db:
            rows(db, "SELECT asset_id FROM asset")
        return
    path = Path(DB_PATH)
    if path.exists():
        return
    db = connect()
    try:
        ddl = (ROOT / "sql/install_schema.sql").read_text()
        ddl = ddl[ddl.index("CREATE TABLE"):].replace("SYSDATE", "CURRENT_TIMESTAMP")
        seed = (ROOT / "sql/demo_data.sql").read_text()
        seed = re.sub(r"(?mi)^(WHENEVER|SET DEFINE) .*\n", "", seed)
        seed = re.sub(r"\bDATE\s+'(\d{4}-\d{2}-\d{2})'", r"'\1'", seed)
        db.executescript(ddl)
        db.executescript((ROOT / "sql/sqlite_triggers.sql").read_text())
        db.executescript('BEGIN;\n' + seed)
    except Exception:
        db.close()
        path.unlink(missing_ok=True)
        raise
    finally:
        db.close()

def rows(db, sql, params=None):
    """Run a parameterized SELECT and return dictionaries."""
    cur = db.cursor()
    try:
        cur.execute(sql, params or {})
        keys = [column[0].lower() for column in cur.description]
        return [dict(zip(keys, values)) for values in cur.fetchall()]
    finally:
        cur.close()

def execute(db, sql, params):
    cur = db.cursor()
    try:
        cur.execute(sql, params)
        return cur.rowcount
    finally:
        cur.close()

def next_id(db, table):
    # Table names are hardcoded; MAX+1 is fine for this single-user demo.
    ident = IDS[table]
    return rows(db, f"SELECT MAX({ident}) AS last_id FROM {table}")[0]["last_id"] or 0

def add(db, table, values):
    ident = IDS[table]
    values = {ident: next_id(db, table) + 1, **values}
    columns = ", ".join(values)
    binds = ", ".join(":" + field for field in values)
    execute(db, f"INSERT INTO {table} ({columns}) VALUES ({binds})", values)


def remove_asset(db, asset_id):
    """Delete an asset and its dependent installations, findings, and remediations."""
    params = {"asset_id": asset_id}
    remediations = execute(
        db,
        "DELETE FROM remediation WHERE finding_id IN (SELECT finding_id FROM finding WHERE asset_id=:asset_id)",
        params,
    )
    findings = execute(db, "DELETE FROM finding WHERE asset_id=:asset_id", params)
    installations = execute(db, "DELETE FROM asset_software WHERE asset_id=:asset_id", params)
    deleted = execute(db, "DELETE FROM asset WHERE asset_id=:asset_id", params)
    if deleted != 1:
        raise ValueError("Asset not found.")
    return {"installations": installations, "findings": findings, "remediations": remediations}


def remove_software(db, software_id):
    """Delete a software record and its asset installation mappings."""
    params = {"software_id": software_id}
    installations = execute(db, "DELETE FROM asset_software WHERE software_id=:software_id", params)
    deleted = execute(db, "DELETE FROM software WHERE software_id=:software_id", params)
    if deleted != 1:
        raise ValueError("Software record not found.")
    return {"installations": installations}


def remove_installation(db, installation_id):
    """Delete a single asset-software installation record."""
    deleted = execute(db, "DELETE FROM asset_software WHERE installation_id=:installation_id", {"installation_id": installation_id})
    if deleted != 1:
        raise ValueError("Installation record not found.")
    return {}


def remove_vulnerability(db, vulnerability_id):
    """Delete a vulnerability and its dependent findings and remediations."""
    params = {"vulnerability_id": vulnerability_id}
    remediations = execute(
        db,
        "DELETE FROM remediation WHERE finding_id IN (SELECT finding_id FROM finding WHERE vulnerability_id=:vulnerability_id)",
        params,
    )
    findings = execute(db, "DELETE FROM finding WHERE vulnerability_id=:vulnerability_id", params)
    deleted = execute(db, "DELETE FROM vulnerability WHERE vulnerability_id=:vulnerability_id", params)
    if deleted != 1:
        raise ValueError("Vulnerability not found.")
    return {"findings": findings, "remediations": remediations}


def remove_finding(db, finding_id):
    """Delete a finding and its dependent remediation notes."""
    params = {"finding_id": finding_id}
    remediations = execute(db, "DELETE FROM remediation WHERE finding_id=:finding_id", params)
    deleted = execute(db, "DELETE FROM finding WHERE finding_id=:finding_id", params)
    if deleted != 1:
        raise ValueError("Finding not found.")
    return {"remediations": remediations}


def remove_remediation(db, remediation_id):
    """Delete a single remediation action note."""
    deleted = execute(db, "DELETE FROM remediation WHERE remediation_id=:remediation_id", {"remediation_id": remediation_id})
    if deleted != 1:
        raise ValueError("Remediation note not found.")
    return {}

def import_cves(db, records):
    existing = {r["reference_code"]: r for r in rows(db, "SELECT * FROM vulnerability")}
    inserted = updated = unchanged = 0
    for record in records:
        old = existing.get(record["reference_code"])
        if old is None:
            add(db, "vulnerability", record)
            inserted += 1
            existing[record["reference_code"]] = record
        elif any(old[k] != record[k] for k in ("title", "severity", "cvss_score")):
            execute(db, """UPDATE vulnerability SET title=:title,
                    cvss_score=:cvss_score, severity=:severity
                    WHERE reference_code=:reference_code""", record)
            updated += 1
            existing[record["reference_code"]] = record
        else:
            unchanged += 1
    return inserted, updated, unchanged
