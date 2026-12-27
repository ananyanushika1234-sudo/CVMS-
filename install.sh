#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

RESET=0
if [[ "${1:-}" == "--reset" ]]; then
  RESET=1
fi

ORACLE_USER="${CVMS_ORACLE_USER:-team}"
ORACLE_PASSWORD="${CVMS_ORACLE_PASSWORD:-team123}"
ORACLE_DSN="${CVMS_ORACLE_DSN:-127.0.0.1:1521/FREEPDB1}"
ORACLE_HOME_DIR="${ORACLE_HOME:-/opt/oracle/product/23ai/dbhomeFree}"
ORACLE_SID_NAME="${ORACLE_SID:-FREE}"
ORACLE_PDB_NAME="${ORACLE_PDB:-FREEPDB1}"

echo "==> Setting up Python virtual environment"
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi
.venv/bin/pip install --upgrade pip >/dev/null
.venv/bin/pip install -r requirements.txt

SQLPLUS="$(command -v sqlplus || true)"
if [[ -z "$SQLPLUS" && -x "$ORACLE_HOME_DIR/bin/sqlplus" ]]; then
  SQLPLUS="$ORACLE_HOME_DIR/bin/sqlplus"
fi

if [[ -z "$SQLPLUS" ]]; then
  echo "ERROR: sqlplus not found. Install Oracle Database Free / SQL*Plus or add it to PATH." >&2
  exit 1
fi

echo "==> Ensuring Oracle schema user '$ORACLE_USER' exists on $ORACLE_PDB_NAME"
if [[ "$RESET" -eq 1 ]]; then
  sudo -u oracle ORACLE_HOME="$ORACLE_HOME_DIR" ORACLE_SID="$ORACLE_SID_NAME" "$SQLPLUS" -s / as sysdba <<SQL
ALTER SESSION SET CONTAINER = $ORACLE_PDB_NAME;
DECLARE
  u_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO u_count FROM dba_users WHERE username = UPPER('$ORACLE_USER');
  IF u_count > 0 THEN
    EXECUTE IMMEDIATE 'DROP USER $ORACLE_USER CASCADE';
  END IF;
END;
/
CREATE USER $ORACLE_USER IDENTIFIED BY "$ORACLE_PASSWORD" QUOTA UNLIMITED ON USERS;
GRANT CREATE SESSION, CREATE TABLE, CREATE TRIGGER, CREATE SEQUENCE TO $ORACLE_USER;
EXIT;
SQL
else
  sudo -u oracle ORACLE_HOME="$ORACLE_HOME_DIR" ORACLE_SID="$ORACLE_SID_NAME" "$SQLPLUS" -s / as sysdba <<SQL
ALTER SESSION SET CONTAINER = $ORACLE_PDB_NAME;
DECLARE
  u_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO u_count FROM dba_users WHERE username = UPPER('$ORACLE_USER');
  IF u_count = 0 THEN
    EXECUTE IMMEDIATE 'CREATE USER $ORACLE_USER IDENTIFIED BY "$ORACLE_PASSWORD" QUOTA UNLIMITED ON USERS';
  ELSE
    EXECUTE IMMEDIATE 'ALTER USER $ORACLE_USER IDENTIFIED BY "$ORACLE_PASSWORD" QUOTA UNLIMITED ON USERS';
  END IF;
END;
/
GRANT CREATE SESSION, CREATE TABLE, CREATE TRIGGER, CREATE SEQUENCE TO $ORACLE_USER;
EXIT;
SQL
fi

TABLE_COUNT=$("$SQLPLUS" -s "$ORACLE_USER/$ORACLE_PASSWORD@$ORACLE_DSN" <<'SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 VERIFY OFF ECHO OFF
SELECT COUNT(*) FROM user_tables;
EXIT;
SQL
)
TABLE_COUNT="$(echo "$TABLE_COUNT" | tr -d '[:space:]')"

if [[ "$TABLE_COUNT" == "0" ]]; then
  echo "==> Creating 6 tables, 4 triggers, and seeding demo records in Oracle"
  "$SQLPLUS" "$ORACLE_USER/$ORACLE_PASSWORD@$ORACLE_DSN" <<'SQL'
@sql/install_schema.sql
@sql/triggers.sql
@sql/demo_data.sql
@sql/validate_demo.sql
@sql/validate_triggers.sql
@sql/reports.sql
EXIT;
SQL
elif [[ "$TABLE_COUNT" == "6" ]]; then
  echo "==> Oracle schema already has 6 tables (pass --reset to recreate from scratch)."
  "$SQLPLUS" "$ORACLE_USER/$ORACLE_PASSWORD@$ORACLE_DSN" <<'SQL'
@sql/validate_triggers.sql
EXIT;
SQL
else
  echo "ERROR: Expected 0 or 6 tables in schema '$ORACLE_USER', found $TABLE_COUNT. Re-run with ./install.sh --reset" >&2
  exit 1
fi

echo "==> Running unit tests"
.venv/bin/python -m unittest discover -s tests -v

echo
echo "Setup complete! Start the app with:"
echo "  ./run.sh"
echo "or:"
echo "  .venv/bin/python app.py"
