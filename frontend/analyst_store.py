"""Single-row analyst changes for the local CVMS demo."""

import re
import subprocess

from oracle_reader import QUERY_TIMEOUT_SECONDS, validate_container_name


class Conflict(Exception):
    pass


class StoreError(Exception):
    pass


def validate_fields(data):
    if not isinstance(data, dict) or set(data) != {"analyst_name", "email", "specialization"}:
        raise ValueError("Provide name, email and specialization.")
    if not all(isinstance(value, str) and value.isprintable() for value in data.values()):
        raise ValueError("Use printable text in each field.")
    name = data["analyst_name"].strip()
    email = data["email"].strip().lower()
    specialty = data["specialization"].strip()
    if not 1 <= len(name) <= 150:
        raise ValueError("Enter a name of up to 150 characters.")
    if len(specialty) > 100:
        raise ValueError("Specialization must be 100 characters or fewer.")
    if len(email) > 150 or not re.fullmatch(
        r"[a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
        r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", email
    ):
        raise ValueError("Enter a valid email address of up to 150 characters.")
    return name, email, specialty


def _text(value):
    # Only hex digits reach SQL*Plus, including for quotes and non-ASCII names.
    return "UTL_I18N.RAW_TO_CHAR(HEXTORAW('" + value.encode().hex() + "'), 'AL32UTF8')"


def statement(method, analyst_id, payload):
    if not isinstance(payload, dict):
        raise ValueError("Expected a JSON object.")
    if method == "POST" and analyst_id is None:
        values = ",\n    ".join(map(_text, validate_fields(payload)))
        return f"INSERT INTO analyst (analyst_name, email, specialization) VALUES ({values});"
    if not analyst_id or not re.fullmatch(r"[1-9][0-9]{0,14}", analyst_id):
        raise ValueError("Invalid analyst ID.")
    if method == "PUT":
        name, email, specialty = map(_text, validate_fields(payload))
        return (f"UPDATE analyst SET analyst_name={name}, email={email},\n    "
                f"specialization={specialty} WHERE analyst_id={analyst_id};")
    if method == "DELETE" and set(payload) == {"confirm_email"}:
        email = payload["confirm_email"]
        if isinstance(email, str) and email.isprintable() and 1 <= len(email) <= 150:
            return (f"DELETE FROM analyst WHERE analyst_id={analyst_id} AND email={_text(email)} "
                    "AND NOT EXISTS (SELECT 1 FROM remediation WHERE analyst_id=analyst.analyst_id) "
                    "AND NOT EXISTS (SELECT 1 FROM finding_evidence WHERE reviewed_by=analyst.analyst_id) "
                    "AND NOT EXISTS (SELECT 1 FROM remediation_history WHERE changed_by=analyst.analyst_id);")
    raise ValueError("Check the analyst and confirm the email before deleting.")


def change(method, analyst_id, payload, container):
    sql = statement(method, analyst_id, payload)
    script = r"""{
  printf 'connect %s/"%s"@//127.0.0.1:1521/XE\n' "$APP_USER" "$APP_USER_PASSWORD"
  cat <<'END_SQL'
WHENEVER OSERROR EXIT FAILURE ROLLBACK
WHENEVER SQLERROR EXIT FAILURE ROLLBACK
SET ECHO OFF FEEDBACK OFF VERIFY OFF DEFINE OFF SERVEROUTPUT ON
BEGIN
  """ + sql + """
  IF SQL%ROWCOUNT <> 1 THEN
    RAISE_APPLICATION_ERROR(-20081, 'Analyst unavailable');
  END IF;
  COMMIT;
  DBMS_OUTPUT.PUT_LINE('CVMS_ANALYST_SAVED');
END;
/
EXIT SUCCESS ROLLBACK
END_SQL
} | sqlplus -s -L /nolog
"""
    try:
        result = subprocess.run(
            ["docker", "exec", "-i", validate_container_name(container), "sh"],
            input=script.encode("ascii"), capture_output=True, timeout=QUERY_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StoreError from exc
    if result.returncode or b"CVMS_ANALYST_SAVED" not in result.stdout.splitlines():
        if b"ORA-00001:" in result.stdout:
            raise Conflict("That email is already registered.")
        if b"ORA-02292:" in result.stdout or b"ORA-20081:" in result.stdout:
            raise Conflict("The analyst changed, is missing, or has linked tasks, evidence or history. Refresh to check.")
        raise StoreError
