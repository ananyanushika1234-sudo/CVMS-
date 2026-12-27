"""Provision a dedicated local Windows Oracle XE 11g schema without resetting data."""
from pathlib import Path
import secrets
import subprocess

import oracledb

ROOT = Path(__file__).resolve().parent
SECRET = ROOT / ".cvms-xe-password"
DSN = "127.0.0.1:1521/XE"
USER = "CVMS_LAB"


def sqlplus(commands):
    script = "WHENEVER OSERROR EXIT FAILURE\nWHENEVER SQLERROR EXIT FAILURE ROLLBACK\n"
    subprocess.run(
        ["sqlplus", "-L", "-s", "/nolog"], cwd=ROOT,
        input=script + commands + "\nEXIT SUCCESS\n", text=True, check=True,
    )


def main():
    oracledb.init_oracle_client()
    if not SECRET.exists():
        password = "Cv9" + secrets.token_hex(12)
        # CREATE USER fails if the account already exists. Never alter another account.
        sqlplus(f"""CONNECT / AS SYSDBA
CREATE USER {USER} IDENTIFIED BY "{password}" DEFAULT TABLESPACE USERS QUOTA 100M ON USERS;
GRANT CREATE SESSION, CREATE TABLE, CREATE TRIGGER TO {USER};""")
        with SECRET.open("x", encoding="ascii") as handle:
            handle.write(password)
    password = SECRET.read_text(encoding="ascii").strip()
    with oracledb.connect(user=USER, password=password, dsn=DSN) as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM user_tables")
            count, = cursor.fetchone()
            if count == 0:
                sqlplus(f"""CONNECT {USER}/"{password}"@{DSN}
@sql/install_schema.sql
@sql/triggers.sql
@sql/demo_data.sql
@sql/validate_demo.sql
@sql/validate_triggers.sql""")
            cursor.execute("SELECT table_name FROM user_tables")
            tables = {name for name, in cursor}
            cursor.execute("SELECT trigger_name FROM user_triggers WHERE status='ENABLED' "
                           "INTERSECT SELECT object_name FROM user_objects "
                           "WHERE object_type='TRIGGER' AND status='VALID'")
            triggers = {name for name, in cursor}
            if tables != {"ASSET", "SOFTWARE", "ASSET_SOFTWARE", "FINDING",
                          "VULNERABILITY", "REMEDIATION"} or triggers != {
                    "TRG_CVSS_SEVERITY", "TRG_FINDING_PRIORITY",
                    "TRG_REFRESH_PRIORITY", "TRG_REMEDIATION_PROGRESS"}:
                raise SystemExit("Unexpected schema. Review existing objects before continuing.")
            print(f"Oracle {conn.version}: {len(tables)} tables and {len(triggers)} valid enabled triggers.")


if __name__ == "__main__":
    main()
