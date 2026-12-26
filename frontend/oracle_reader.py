"""Read-only Oracle 11g XE reader for the local CVMS frontend.

Executes allowlisted SELECT queries inside the running Oracle container via
``docker exec`` and ``sqlplus`` using the container's own environment variables.
Host credentials and ``.env`` files are never read, stored, or logged.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

DEFAULT_CONTAINER = "cvms-oracle-1"
CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
ORACLE_ERROR_RE = re.compile(r"\b(?:ORA|SP2|PLS)-\d{4,5}:[^\r\n]{0,200}")
MARKER = "@@CVMS_JSON@@"
QUERY_TIMEOUT_SECONDS = 20


class OracleReadError(RuntimeError):
    """Sanitized error raised when the read-only Oracle query fails."""


@dataclass(frozen=True)
class ReportSpec:
    id: str
    category: str
    title: str
    description: str
    sql: str
    params: tuple[str, ...] = ()
    source_ref: str = ""


def validate_container_name(name: str) -> str:
    if not CONTAINER_NAME_RE.fullmatch(name):
        raise OracleReadError("Invalid Oracle container name.")
    return name


def _sanitize_stderr(raw: str) -> str:
    """Return a safe diagnostic without leaking connection strings or secrets."""
    codes = ORACLE_ERROR_RE.findall(raw)
    if codes:
        cleaned = "; ".join(code.strip() for code in codes[:3])
        return f"Oracle reported: {cleaned}"
    lower = raw.lower()
    if "no such container" in lower or "is not running" in lower:
        return "Oracle container is not running. Start it before querying live data."
    if "permission denied" in lower:
        return "Docker permission denied when accessing the Oracle container."
    if "docker" in lower and ("not found" in lower or "cannot find" in lower):
        return "Docker CLI is unavailable on PATH."
    return "Read-only Oracle query failed. Check that the Oracle container is healthy."


def _run_sqlplus_script(sql_body: str, container: str) -> list[dict[str, Any]]:
    container = validate_container_name(container)
    # Credentials expand only inside the container shell and never hit host args or logs.
    shell_script = (
        "{\n"
        '  printf \'connect %s/"%s"@//127.0.0.1:1521/XE\\n\' "$APP_USER" "$APP_USER_PASSWORD"\n'
        "  cat <<'CVMS_SQL_EOF'\n"
        "WHENEVER SQLERROR EXIT SQL.SQLCODE\n"
        "WHENEVER OSERROR EXIT FAILURE\n"
        "SET ECHO OFF FEEDBACK OFF HEADING OFF VERIFY OFF DEFINE OFF TERMOUT ON\n"
        "SET SERVEROUTPUT ON SIZE UNLIMITED FORMAT WRAPPED\n"
        "SET LINESIZE 32767\n"
        "SET TRIMSPOOL ON\n"
        "SET PAGESIZE 0\n"
        "SET LONG 1000000\n"
        "SET LONGCHUNKSIZE 32767\n"
        "SET TRANSACTION READ ONLY;\n"
        f"{sql_body.strip()}\n"
        "ROLLBACK;\n"
        "EXIT SUCCESS\n"
        "CVMS_SQL_EOF\n"
        "} | sqlplus -s -L /nolog\n"
    ).encode("utf-8")

    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", container, "sh"],
            input=shell_script,
            capture_output=True,
            timeout=QUERY_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise OracleReadError("Docker CLI is not installed or not on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise OracleReadError("Read-only Oracle query timed out.") from exc

    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")

    if proc.returncode != 0:
        raise OracleReadError(_sanitize_stderr(stderr + "\n" + stdout))

    records: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            payload = line[len(MARKER) :]
            try:
                records.append(json.loads(payload))
            except json.JSONDecodeError as exc:
                raise OracleReadError("Oracle returned malformed JSON record output.") from exc
    return records


# Reusable PL/SQL JSON helpers placed inside each anonymous read-only block.
_PLSQL_JSON_HELPERS = r"""
  PROCEDURE emit_raw(p_line IN VARCHAR2) IS
  BEGIN
    DBMS_OUTPUT.PUT_LINE('@@CVMS_JSON@@' || p_line);
  END;

  FUNCTION jesc(p_text IN VARCHAR2) RETURN VARCHAR2 IS
    v_out VARCHAR2(32767) := '';
    v_ch  VARCHAR2(4);
    v_ord PLS_INTEGER;
  BEGIN
    IF p_text IS NULL THEN
      RETURN NULL;
    END IF;
    FOR i IN 1 .. LENGTH(p_text) LOOP
      v_ch := SUBSTR(p_text, i, 1);
      v_ord := ASCII(v_ch);
      IF v_ch = '\' THEN
        v_out := v_out || '\\';
      ELSIF v_ch = '"' THEN
        v_out := v_out || '\"';
      ELSIF v_ord = 10 THEN
        v_out := v_out || '\n';
      ELSIF v_ord = 13 THEN
        v_out := v_out || '\r';
      ELSIF v_ord = 9 THEN
        v_out := v_out || '\t';
      ELSIF v_ord < 32 THEN
        v_out := v_out || '\u' || LPAD(LOWER(TO_CHAR(v_ord, 'FMXX')), 4, '0');
      ELSE
        v_out := v_out || v_ch;
      END IF;
    END LOOP;
    RETURN v_out;
  END;

  FUNCTION jstr(p_text IN VARCHAR2) RETURN VARCHAR2 IS
  BEGIN
    IF p_text IS NULL THEN
      RETURN 'null';
    END IF;
    RETURN '"' || jesc(p_text) || '"';
  END;

  FUNCTION jnum(p_val IN NUMBER) RETURN VARCHAR2 IS
    v_s VARCHAR2(64);
  BEGIN
    IF p_val IS NULL THEN
      RETURN 'null';
    END IF;
    v_s := TO_CHAR(p_val, 'TM9', 'NLS_NUMERIC_CHARACTERS=.,');
    IF SUBSTR(v_s, 1, 1) = '.' THEN
      v_s := '0' || v_s;
    ELSIF SUBSTR(v_s, 1, 2) = '-.' THEN
      v_s := '-0' || SUBSTR(v_s, 2);
    END IF;
    RETURN v_s;
  END;

  PROCEDURE emit_clob(p_type IN VARCHAR2, p_id IN VARCHAR2, p_field IN VARCHAR2, p_clob IN CLOB) IS
    v_len   PLS_INTEGER;
    v_pos   PLS_INTEGER := 1;
    v_chunk VARCHAR2(4000);
  BEGIN
    IF p_clob IS NULL THEN
      RETURN;
    END IF;
    v_len := DBMS_LOB.GETLENGTH(p_clob);
    WHILE v_pos <= v_len LOOP
      v_chunk := DBMS_LOB.SUBSTR(p_clob, 2000, v_pos);
      emit_raw('{"t":"_clob","p":' || jstr(p_type) || ',"id":' || jstr(p_id)
        || ',"f":' || jstr(p_field) || ',"v":' || jstr(v_chunk) || '}');
      v_pos := v_pos + 2000;
    END LOOP;
  END;
"""


def _snapshot_sql() -> str:
    return (
        "DECLARE\n"
        + _PLSQL_JSON_HELPERS
        + """
BEGIN
  FOR r IN (SELECT source_id, source_name, source_url FROM data_source ORDER BY source_id) LOOP
    emit_raw('{"t":"data_source","d":{"source_id":' || jnum(r.source_id)
      || ',"source_name":' || jstr(r.source_name)
      || ',"source_url":' || jstr(r.source_url) || '}}');
  END LOOP;

  FOR r IN (
    SELECT run_id, source_id,
           TO_CHAR(started_at, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS started_at,
           CASE WHEN ended_at IS NOT NULL
                THEN TO_CHAR(ended_at, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') END AS ended_at,
           dataset_version, manifest_locator, retrieved_count, accepted_count,
           rejected_count, applied_count, status, error_summary
    FROM import_run
    ORDER BY run_id DESC
  ) LOOP
    emit_raw('{"t":"import_run","d":{"run_id":' || jnum(r.run_id)
      || ',"source_id":' || jnum(r.source_id)
      || ',"started_at":' || jstr(r.started_at)
      || ',"ended_at":' || jstr(r.ended_at)
      || ',"dataset_version":' || jstr(r.dataset_version)
      || ',"manifest_locator":' || jstr(r.manifest_locator)
      || ',"retrieved_count":' || jnum(r.retrieved_count)
      || ',"accepted_count":' || jnum(r.accepted_count)
      || ',"rejected_count":' || jnum(r.rejected_count)
      || ',"applied_count":' || jnum(r.applied_count)
      || ',"status":' || jstr(r.status)
      || ',"error_summary":' || jstr(r.error_summary) || '}}');
  END LOOP;

  FOR r IN (
    SELECT run_id, row_locator, external_id, reason
    FROM import_reject
    ORDER BY run_id DESC, row_locator
  ) LOOP
    emit_raw('{"t":"import_reject","d":{"run_id":' || jnum(r.run_id)
      || ',"row_locator":' || jstr(r.row_locator)
      || ',"external_id":' || jstr(r.external_id)
      || ',"reason":' || jstr(r.reason) || '}}');
  END LOOP;

  FOR r IN (
    SELECT vuln_id, cve_id, description, cvss_version, cvss_score, cvss_source,
           severity,
           CASE WHEN published_date IS NOT NULL
                THEN TO_CHAR(published_date, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') END AS published_date,
           TO_CHAR(last_modified_date, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS last_modified_date,
           revision_hash, nvd_status, source_id, last_applied_run_id
    FROM vulnerability
    ORDER BY cvss_score DESC NULLS LAST, cve_id
  ) LOOP
    emit_raw('{"t":"vulnerability","d":{"vuln_id":' || jnum(r.vuln_id)
      || ',"cve_id":' || jstr(r.cve_id)
      || ',"description":null'
      || ',"cvss_version":' || jstr(r.cvss_version)
      || ',"cvss_score":' || jnum(r.cvss_score)
      || ',"cvss_source":' || jstr(r.cvss_source)
      || ',"severity":' || jstr(r.severity)
      || ',"published_date":' || jstr(r.published_date)
      || ',"last_modified_date":' || jstr(r.last_modified_date)
      || ',"revision_hash":' || jstr(TRIM(r.revision_hash))
      || ',"nvd_status":' || jstr(r.nvd_status)
      || ',"source_id":' || jnum(r.source_id)
      || ',"last_applied_run_id":' || jnum(r.last_applied_run_id) || '}}');
    emit_clob('vulnerability', TO_CHAR(r.vuln_id), 'description', r.description);
  END LOOP;

  FOR r IN (
    SELECT config_id, vuln_id, config_ordinal, original_config
    FROM applicability_config
    ORDER BY vuln_id, config_ordinal
  ) LOOP
    emit_raw('{"t":"applicability_config","d":{"config_id":' || jnum(r.config_id)
      || ',"vuln_id":' || jnum(r.vuln_id)
      || ',"config_ordinal":' || jnum(r.config_ordinal)
      || ',"original_config":""}}');
    emit_clob('applicability_config', TO_CHAR(r.config_id), 'original_config', r.original_config);
  END LOOP;

  FOR r IN (
    SELECT software_id, software_name, vendor, cpe_part, cpe_vendor, cpe_product
    FROM software
    ORDER BY cpe_vendor, cpe_product, cpe_part
  ) LOOP
    emit_raw('{"t":"software","d":{"software_id":' || jnum(r.software_id)
      || ',"software_name":' || jstr(r.software_name)
      || ',"vendor":' || jstr(r.vendor)
      || ',"cpe_part":' || jstr(r.cpe_part)
      || ',"cpe_vendor":' || jstr(r.cpe_vendor)
      || ',"cpe_product":' || jstr(r.cpe_product) || '}}');
  END LOOP;

  FOR r IN (
    SELECT vs.config_id, c.vuln_id, vs.criterion_path, vs.software_id, vs.cpe_uri,
           vs.match_criteria_id, vs.vulnerable_flag, vs.version_start_incl,
           vs.version_start_excl, vs.version_end_incl, vs.version_end_excl
    FROM vuln_software vs
    JOIN applicability_config c ON c.config_id = vs.config_id
    ORDER BY c.vuln_id, vs.config_id, vs.criterion_path
  ) LOOP
    emit_raw('{"t":"vuln_software","d":{"config_id":' || jnum(r.config_id)
      || ',"vuln_id":' || jnum(r.vuln_id)
      || ',"criterion_path":' || jstr(r.criterion_path)
      || ',"software_id":' || jnum(r.software_id)
      || ',"cpe_uri":' || jstr(r.cpe_uri)
      || ',"match_criteria_id":' || jstr(r.match_criteria_id)
      || ',"vulnerable_flag":' || jstr(r.vulnerable_flag)
      || ',"version_start_incl":' || jstr(r.version_start_incl)
      || ',"version_start_excl":' || jstr(r.version_start_excl)
      || ',"version_end_incl":' || jstr(r.version_end_incl)
      || ',"version_end_excl":' || jstr(r.version_end_excl) || '}}');
  END LOOP;

  FOR r IN (
    SELECT reference_id, vuln_id, reference_url, reference_source
    FROM vuln_reference
    ORDER BY vuln_id, reference_id
  ) LOOP
    emit_raw('{"t":"vuln_reference","d":{"reference_id":' || jnum(r.reference_id)
      || ',"vuln_id":' || jnum(r.vuln_id)
      || ',"reference_url":' || jstr(r.reference_url)
      || ',"reference_source":' || jstr(r.reference_source) || '}}');
  END LOOP;

  FOR r IN (
    SELECT reference_id, tag
    FROM reference_tag
    ORDER BY reference_id, tag
  ) LOOP
    emit_raw('{"t":"reference_tag","d":{"reference_id":' || jnum(r.reference_id)
      || ',"tag":' || jstr(r.tag) || '}}');
  END LOOP;

  FOR r IN (
    SELECT a.asset_id, a.asset_name, a.asset_type, a.ip_address, a.department,
           a.environment, rs.total_findings, rs.critical_findings, rs.high_findings,
           rs.unresolved_findings, rs.pending_review, rs.open_tasks, rs.overdue_tasks
    FROM asset a
    LEFT JOIN v_asset_risk_summary rs ON rs.asset_id = a.asset_id
    ORDER BY rs.unresolved_findings DESC, rs.overdue_tasks DESC, a.asset_name
  ) LOOP
    emit_raw('{"t":"asset","d":{"asset_id":' || jnum(r.asset_id)
      || ',"asset_name":' || jstr(r.asset_name)
      || ',"asset_type":' || jstr(r.asset_type)
      || ',"ip_address":' || jstr(r.ip_address)
      || ',"department":' || jstr(r.department)
      || ',"environment":' || jstr(r.environment)
      || ',"total_findings":' || jnum(r.total_findings)
      || ',"critical_findings":' || jnum(r.critical_findings)
      || ',"high_findings":' || jnum(r.high_findings)
      || ',"unresolved_findings":' || jnum(r.unresolved_findings)
      || ',"pending_review":' || jnum(r.pending_review)
      || ',"open_tasks":' || jnum(r.open_tasks)
      || ',"overdue_tasks":' || jnum(r.overdue_tasks) || '}}');
  END LOOP;

  FOR r IN (
    SELECT i.installation_id, i.asset_id, i.software_id, i.installation_slot,
           i.installed_version,
           CASE WHEN i.installation_date IS NOT NULL
                THEN TO_CHAR(i.installation_date, 'YYYY-MM-DD') END AS installation_date,
           i.observed_cpe, s.software_name, s.cpe_part, s.cpe_vendor, s.cpe_product
    FROM asset_software i
    JOIN software s ON s.software_id = i.software_id
    ORDER BY i.asset_id, s.cpe_product, i.installation_slot
  ) LOOP
    emit_raw('{"t":"asset_software","d":{"installation_id":' || jnum(r.installation_id)
      || ',"asset_id":' || jnum(r.asset_id)
      || ',"software_id":' || jnum(r.software_id)
      || ',"installation_slot":' || jstr(r.installation_slot)
      || ',"installed_version":' || jstr(r.installed_version)
      || ',"installation_date":' || jstr(r.installation_date)
      || ',"observed_cpe":' || jstr(r.observed_cpe)
      || ',"software_name":' || jstr(r.software_name)
      || ',"cpe_part":' || jstr(r.cpe_part)
      || ',"cpe_vendor":' || jstr(r.cpe_vendor)
      || ',"cpe_product":' || jstr(r.cpe_product) || '}}');
  END LOOP;

  FOR r IN (
    SELECT f.asset_vuln_id, f.asset_id, a.asset_name, a.environment, a.department,
           f.vuln_id, v.cve_id, v.severity, v.cvss_score, v.cvss_version,
           TO_CHAR(f.detected_date, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS detected_date,
           f.status, f.verification_status,
           CASE WHEN f.last_verified_date IS NOT NULL
                THEN TO_CHAR(f.last_verified_date, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') END AS last_verified_date
    FROM asset_vulnerability f
    JOIN asset a ON a.asset_id = f.asset_id
    JOIN vulnerability v ON v.vuln_id = f.vuln_id
    ORDER BY a.environment DESC, v.cvss_score DESC NULLS LAST, a.asset_name, v.cve_id
  ) LOOP
    emit_raw('{"t":"asset_vulnerability","d":{"asset_vuln_id":' || jnum(r.asset_vuln_id)
      || ',"asset_id":' || jnum(r.asset_id)
      || ',"asset_name":' || jstr(r.asset_name)
      || ',"environment":' || jstr(r.environment)
      || ',"department":' || jstr(r.department)
      || ',"vuln_id":' || jnum(r.vuln_id)
      || ',"cve_id":' || jstr(r.cve_id)
      || ',"severity":' || jstr(r.severity)
      || ',"cvss_score":' || jnum(r.cvss_score)
      || ',"cvss_version":' || jstr(r.cvss_version)
      || ',"detected_date":' || jstr(r.detected_date)
      || ',"status":' || jstr(r.status)
      || ',"verification_status":' || jstr(r.verification_status)
      || ',"last_verified_date":' || jstr(r.last_verified_date) || '}}');
  END LOOP;

  FOR r IN (
    SELECT a.analyst_id, a.analyst_name, a.email, a.specialization,
           w.assigned_tasks, w.open_tasks, w.overdue_tasks
    FROM analyst a
    LEFT JOIN v_analyst_workload w ON w.analyst_id = a.analyst_id
    ORDER BY a.analyst_name
  ) LOOP
    emit_raw('{"t":"analyst","d":{"analyst_id":' || jnum(r.analyst_id)
      || ',"analyst_name":' || jstr(r.analyst_name)
      || ',"email":' || jstr(r.email)
      || ',"specialization":' || jstr(r.specialization)
      || ',"assigned_tasks":' || jnum(r.assigned_tasks)
      || ',"open_tasks":' || jnum(r.open_tasks)
      || ',"overdue_tasks":' || jnum(r.overdue_tasks) || '}}');
  END LOOP;

  FOR r IN (
    SELECT e.evidence_id, e.asset_vuln_id, e.run_id, e.reviewed_by,
           an.analyst_name AS reviewer_name, e.source_locator,
           e.inventory_snapshot,
           TO_CHAR(e.reviewed_at, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS reviewed_at,
           e.disposition, e.explanation
    FROM finding_evidence e
    LEFT JOIN analyst an ON an.analyst_id = e.reviewed_by
    ORDER BY e.asset_vuln_id, e.reviewed_at DESC, e.evidence_id
  ) LOOP
    emit_raw('{"t":"finding_evidence","d":{"evidence_id":' || jnum(r.evidence_id)
      || ',"asset_vuln_id":' || jnum(r.asset_vuln_id)
      || ',"run_id":' || jnum(r.run_id)
      || ',"reviewed_by":' || jnum(r.reviewed_by)
      || ',"reviewer_name":' || jstr(r.reviewer_name)
      || ',"source_locator":' || jstr(r.source_locator)
      || ',"inventory_snapshot":""'
      || ',"reviewed_at":' || jstr(r.reviewed_at)
      || ',"disposition":' || jstr(r.disposition)
      || ',"explanation":' || jstr(r.explanation) || '}}');
    emit_clob('finding_evidence', TO_CHAR(r.evidence_id), 'inventory_snapshot', r.inventory_snapshot);
  END LOOP;

  FOR r IN (
    SELECT r.remediation_id, r.asset_vuln_id, r.asset_id, a.asset_name,
           a.environment, a.department, r.cve_id, r.analyst_id, r.analyst_name,
           r.action_taken, r.status,
           CASE WHEN r.assigned_date IS NOT NULL
                THEN TO_CHAR(r.assigned_date, 'YYYY-MM-DD') END AS assigned_date,
           CASE WHEN r.due_date IS NOT NULL
                THEN TO_CHAR(r.due_date, 'YYYY-MM-DD') END AS due_date,
           CASE WHEN r.completion_date IS NOT NULL
                THEN TO_CHAR(r.completion_date, 'YYYY-MM-DD') END AS completion_date,
           r.is_overdue
    FROM v_remediation_summary r
    JOIN asset a ON a.asset_id = r.asset_id
    ORDER BY r.is_overdue DESC, r.due_date NULLS LAST, r.remediation_id
  ) LOOP
    emit_raw('{"t":"remediation","d":{"remediation_id":' || jnum(r.remediation_id)
      || ',"asset_vuln_id":' || jnum(r.asset_vuln_id)
      || ',"asset_id":' || jnum(r.asset_id)
      || ',"asset_name":' || jstr(r.asset_name)
      || ',"environment":' || jstr(r.environment)
      || ',"department":' || jstr(r.department)
      || ',"cve_id":' || jstr(r.cve_id)
      || ',"analyst_id":' || jnum(r.analyst_id)
      || ',"analyst_name":' || jstr(r.analyst_name)
      || ',"action_taken":' || jstr(r.action_taken)
      || ',"status":' || jstr(r.status)
      || ',"assigned_date":' || jstr(r.assigned_date)
      || ',"due_date":' || jstr(r.due_date)
      || ',"completion_date":' || jstr(r.completion_date)
      || ',"is_overdue":' || jnum(r.is_overdue) || '}}');
  END LOOP;

  FOR r IN (
    SELECT h.history_id, h.remediation_id, h.old_status, h.new_status,
           h.changed_by, an.analyst_name AS changed_by_name,
           TO_CHAR(h.changed_at, 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS changed_at,
           h.remarks
    FROM remediation_history h
    LEFT JOIN analyst an ON an.analyst_id = h.changed_by
    ORDER BY h.changed_at DESC, h.history_id DESC
  ) LOOP
    emit_raw('{"t":"remediation_history","d":{"history_id":' || jnum(r.history_id)
      || ',"remediation_id":' || jnum(r.remediation_id)
      || ',"old_status":' || jstr(r.old_status)
      || ',"new_status":' || jstr(r.new_status)
      || ',"changed_by":' || jnum(r.changed_by)
      || ',"changed_by_name":' || jstr(r.changed_by_name)
      || ',"changed_at":' || jstr(r.changed_at)
      || ',"remarks":' || jstr(r.remarks) || '}}');
  END LOOP;

  FOR r IN (
    SELECT
      (SELECT COUNT(*) FROM vulnerability) AS cves,
      (SELECT COUNT(*) FROM vulnerability WHERE severity = 'CRITICAL') AS critical_cves,
      (SELECT COUNT(*) FROM vulnerability WHERE cvss_score IS NULL) AS unscored_cves,
      (SELECT COUNT(*) FROM asset) AS assets,
      (SELECT COUNT(*) FROM software) AS software_products,
      (SELECT COUNT(*) FROM asset_software) AS installations,
      (SELECT COUNT(*) FROM analyst) AS analysts,
      (SELECT COUNT(*) FROM asset_vulnerability) AS findings,
      (SELECT COUNT(*) FROM v_unresolved_vulnerabilities) AS unresolved_findings,
      (SELECT COUNT(*) FROM v_unresolved_vulnerabilities WHERE verification_status = 'PENDING') AS unresolved_pending_review,
      (SELECT COUNT(*) FROM v_unresolved_vulnerabilities WHERE verification_status = 'VERIFIED') AS unresolved_verified,
      (SELECT COUNT(*) FROM remediation) AS tasks,
      (SELECT COUNT(*) FROM v_remediation_summary WHERE status <> 'COMPLETED') AS open_tasks,
      (SELECT COUNT(*) FROM v_remediation_summary WHERE is_overdue = 1) AS overdue_tasks,
      (SELECT COUNT(*) FROM finding_evidence) AS evidence_rows,
      (SELECT COUNT(*) FROM remediation_history) AS history_rows,
      (SELECT COUNT(*) FROM import_run) AS import_runs,
      (SELECT COUNT(*) FROM import_reject) AS import_rejects,
      (SELECT COUNT(*) FROM vuln_software) AS criteria_rows,
      (SELECT COUNT(*) FROM vuln_reference) AS reference_rows
    FROM dual
  ) LOOP
    emit_raw('{"t":"portfolio","d":{"cves":' || jnum(r.cves)
      || ',"critical_cves":' || jnum(r.critical_cves)
      || ',"unscored_cves":' || jnum(r.unscored_cves)
      || ',"assets":' || jnum(r.assets)
      || ',"software_products":' || jnum(r.software_products)
      || ',"installations":' || jnum(r.installations)
      || ',"analysts":' || jnum(r.analysts)
      || ',"findings":' || jnum(r.findings)
      || ',"unresolved_findings":' || jnum(r.unresolved_findings)
      || ',"unresolved_pending_review":' || jnum(r.unresolved_pending_review)
      || ',"unresolved_verified":' || jnum(r.unresolved_verified)
      || ',"tasks":' || jnum(r.tasks)
      || ',"open_tasks":' || jnum(r.open_tasks)
      || ',"overdue_tasks":' || jnum(r.overdue_tasks)
      || ',"evidence_rows":' || jnum(r.evidence_rows)
      || ',"history_rows":' || jnum(r.history_rows)
      || ',"import_runs":' || jnum(r.import_runs)
      || ',"import_rejects":' || jnum(r.import_rejects)
      || ',"criteria_rows":' || jnum(r.criteria_rows)
      || ',"reference_rows":' || jnum(r.reference_rows) || '}}');
  END LOOP;

  FOR r IN (
    SELECT NVL(severity, 'UNSCORED') AS severity, COUNT(*) AS cve_count
    FROM vulnerability
    GROUP BY NVL(severity, 'UNSCORED')
    ORDER BY cve_count DESC, severity
  ) LOOP
    emit_raw('{"t":"severity_bucket","d":{"severity":' || jstr(r.severity)
      || ',"cve_count":' || jnum(r.cve_count) || '}}');
  END LOOP;
END;
/
"""
    )


def fetch_snapshot(container: str | None = None) -> dict[str, Any]:
    """Fetch a consistent read-only snapshot of all CVMS tables and views."""
    target = container or os.environ.get("CVMS_ORACLE_CONTAINER", DEFAULT_CONTAINER)
    records = _run_sqlplus_script(_snapshot_sql(), target)

    buckets: dict[str, list[dict[str, Any]]] = {
        "data_source": [],
        "import_run": [],
        "import_reject": [],
        "vulnerability": [],
        "applicability_config": [],
        "software": [],
        "vuln_software": [],
        "vuln_reference": [],
        "reference_tag": [],
        "asset": [],
        "asset_software": [],
        "asset_vulnerability": [],
        "analyst": [],
        "finding_evidence": [],
        "remediation": [],
        "remediation_history": [],
        "severity_bucket": [],
    }
    portfolio: dict[str, int] = {}
    clob_chunks: dict[tuple[str, str, str], list[str]] = {}

    for rec in records:
        kind = rec.get("t")
        if kind == "_clob":
            key = (str(rec["p"]), str(rec["id"]), str(rec["f"]))
            clob_chunks.setdefault(key, []).append(str(rec.get("v", "")))
        elif kind == "portfolio":
            portfolio = rec.get("d", {})
        elif kind in buckets:
            buckets[kind].append(rec.get("d", {}))

    id_fields = {
        "vulnerability": "vuln_id",
        "applicability_config": "config_id",
        "finding_evidence": "evidence_id",
    }
    for (table, row_id, field), chunks in clob_chunks.items():
        id_col = id_fields.get(table)
        if not id_col:
            continue
        for row in buckets.get(table, []):
            if str(row.get(id_col)) == row_id:
                row[field] = "".join(chunks)
                break

    # Attach nested child lists for convenient detail drawers in the UI.
    tags_by_ref: dict[int, list[str]] = {}
    for row in buckets["reference_tag"]:
        tags_by_ref.setdefault(int(row["reference_id"]), []).append(row["tag"])
    for ref in buckets["vuln_reference"]:
        ref["tags"] = tags_by_ref.get(int(ref["reference_id"]), [])

    return {
        "mode": "read-only",
        "source": "oracle-11g-xe",
        "container": validate_container_name(target),
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "portfolio": portfolio,
        "severity_buckets": buckets["severity_bucket"],
        "data_sources": buckets["data_source"],
        "import_runs": buckets["import_run"],
        "import_rejects": buckets["import_reject"],
        "vulnerabilities": buckets["vulnerability"],
        "applicability_configs": buckets["applicability_config"],
        "software": buckets["software"],
        "vuln_software": buckets["vuln_software"],
        "vuln_references": buckets["vuln_reference"],
        "assets": buckets["asset"],
        "asset_software": buckets["asset_software"],
        "findings": buckets["asset_vulnerability"],
        "analysts": buckets["analyst"],
        "finding_evidence": buckets["finding_evidence"],
        "remediations": buckets["remediation"],
        "remediation_history": buckets["remediation_history"],
    }


REPORTS: dict[str, ReportSpec] = {
    "v_critical_vulnerabilities": ReportSpec(
        id="v_critical_vulnerabilities",
        category="Required Views",
        title="V_CRITICAL_VULNERABILITIES",
        description="Critical-severity vulnerabilities joined with linked vulnerable software products.",
        source_ref="sql/06_views/01_create_views.sql",
        sql="""SELECT cve_id, cvss_score, cvss_version,
       CASE WHEN published_date IS NOT NULL THEN TO_CHAR(published_date, 'YYYY-MM-DD') END AS published_date,
       software_name, vendor, cpe_vendor, cpe_product
FROM v_critical_vulnerabilities
ORDER BY cvss_score DESC NULLS LAST, cve_id, cpe_product""",
    ),
    "v_unresolved_vulnerabilities": ReportSpec(
        id="v_unresolved_vulnerabilities",
        category="Required Views",
        title="V_UNRESOLVED_VULNERABILITIES",
        description="Findings currently in OPEN or IN_PROGRESS lifecycle state (pending and verified labeled explicitly).",
        source_ref="sql/06_views/01_create_views.sql",
        sql="""SELECT asset_vuln_id, asset_name, environment, cve_id, severity,
       cvss_score, cvss_version, status, verification_status,
       TO_CHAR(detected_date, 'YYYY-MM-DD') AS detected_date
FROM v_unresolved_vulnerabilities
ORDER BY asset_name, cve_id""",
    ),
    "v_remediation_summary": ReportSpec(
        id="v_remediation_summary",
        category="Required Views",
        title="V_REMEDIATION_SUMMARY",
        description="Remediation tasks joined to findings, CVEs, analysts, and computed overdue indicator.",
        source_ref="sql/06_views/01_create_views.sql",
        sql="""SELECT remediation_id, cve_id, analyst_name, status,
       TO_CHAR(assigned_date, 'YYYY-MM-DD') AS assigned_date,
       TO_CHAR(due_date, 'YYYY-MM-DD') AS due_date,
       TO_CHAR(completion_date, 'YYYY-MM-DD') AS completion_date,
       is_overdue
FROM v_remediation_summary
ORDER BY remediation_id""",
    ),
    "v_asset_risk_summary": ReportSpec(
        id="v_asset_risk_summary",
        category="Required Views",
        title="V_ASSET_RISK_SUMMARY",
        description="Per-asset counts of total, critical, high, unresolved, pending-review findings and open/overdue tasks.",
        source_ref="sql/06_views/01_create_views.sql",
        sql="""SELECT asset_name, environment, total_findings, critical_findings,
       high_findings, unresolved_findings, pending_review, open_tasks, overdue_tasks
FROM v_asset_risk_summary
ORDER BY unresolved_findings DESC, overdue_tasks DESC, asset_name""",
    ),
    "v_analyst_workload": ReportSpec(
        id="v_analyst_workload",
        category="Required Views",
        title="V_ANALYST_WORKLOAD",
        description="Task assignments, open tasks, and overdue tasks grouped by analyst.",
        source_ref="sql/06_views/01_create_views.sql",
        sql="""SELECT analyst_name, assigned_tasks, open_tasks, overdue_tasks
FROM v_analyst_workload
ORDER BY open_tasks DESC, analyst_name""",
    ),
    "r01_critical_records": ReportSpec(
        id="r01_critical_records",
        category="Basic (1 to 4)",
        title="1. Critical Vulnerability Records",
        description="CVEs whose stored severity equals CRITICAL, ordered by CVSS score descending.",
        source_ref="sql/05_queries/01_basic_queries.sql",
        sql="""SELECT cve_id, cvss_version, cvss_score,
       CASE WHEN published_date IS NOT NULL THEN TO_CHAR(published_date, 'YYYY-MM-DD') END AS published_date
FROM vulnerability WHERE severity = 'CRITICAL'
ORDER BY cvss_score DESC NULLS LAST, cve_id""",
    ),
    "r02_by_vendor": ReportSpec(
        id="r02_by_vendor",
        category="Basic (1 to 4)",
        title="2. CVEs by Canonical CPE Vendor",
        description="CVEs containing at least one vulnerable applicability criterion for the selected vendor.",
        source_ref="sql/05_queries/01_basic_queries.sql",
        params=("cpe_vendor",),
        sql="""SELECT v.cve_id, v.nvd_status
FROM vulnerability v
WHERE EXISTS (
    SELECT 1 FROM applicability_config c
    JOIN vuln_software vs ON vs.config_id = c.config_id
    JOIN software s ON s.software_id = vs.software_id
    WHERE c.vuln_id = v.vuln_id AND vs.vulnerable_flag = 'Y'
      AND s.cpe_vendor = '{cpe_vendor}'
)
ORDER BY v.cve_id""",
    ),
    "r03_severity_buckets": ReportSpec(
        id="r03_severity_buckets",
        category="Basic (1 to 4)",
        title="3. CVE Count by Severity Bucket",
        description="Preserves missing severity in its own explicit UNSCORED bucket.",
        source_ref="sql/05_queries/01_basic_queries.sql",
        sql="""SELECT NVL(severity, 'UNSCORED') AS severity, COUNT(*) AS cve_count
FROM vulnerability GROUP BY NVL(severity, 'UNSCORED')
ORDER BY cve_count DESC, severity""",
    ),
    "r04_recent_30_days": ReportSpec(
        id="r04_recent_30_days",
        category="Basic (1 to 4)",
        title="4. CVEs Published in Previous 30 Days",
        description="Uses UTC system timestamp minus 30 days.",
        source_ref="sql/05_queries/01_basic_queries.sql",
        sql="""SELECT cve_id,
       TO_CHAR(published_date, 'YYYY-MM-DD') AS published_date,
       nvd_status
FROM vulnerability
WHERE published_date >= SYS_EXTRACT_UTC(SYSTIMESTAMP) - INTERVAL '30' DAY
ORDER BY published_date DESC, cve_id""",
    ),
    "r05_findings_for_cve": ReportSpec(
        id="r05_findings_for_cve",
        category="Joins (5 to 8)",
        title="5. Asset Findings for Selected CVE",
        description="Lifecycle and verification status across assets matching the selected CVE.",
        source_ref="sql/05_queries/02_join_queries.sql",
        params=("cve_id",),
        sql="""SELECT a.asset_name, f.status, f.verification_status
FROM vulnerability v
JOIN asset_vulnerability f ON f.vuln_id = v.vuln_id
JOIN asset a ON a.asset_id = f.asset_id
WHERE v.cve_id = '{cve_id}'
ORDER BY a.asset_name""",
    ),
    "r06_full_inventory": ReportSpec(
        id="r06_full_inventory",
        category="Joins (5 to 8)",
        title="6. Asset Inventory (Including Empty Assets)",
        description="LEFT JOIN keeps assets that have no recorded software installations.",
        source_ref="sql/05_queries/02_join_queries.sql",
        sql="""SELECT a.asset_name, s.cpe_vendor, s.cpe_product, i.installation_slot, i.installed_version
FROM asset a
LEFT JOIN asset_software i ON i.asset_id = a.asset_id
LEFT JOIN software s ON s.software_id = i.software_id
ORDER BY a.asset_name, s.cpe_product, i.installation_slot""",
    ),
    "r07_criteria_for_product": ReportSpec(
        id="r07_criteria_for_product",
        category="Joins (5 to 8)",
        title="7. Vulnerable Criteria for Software Product",
        description="Projected CPE criteria and version bounds for a specific part, vendor, and product.",
        source_ref="sql/05_queries/02_join_queries.sql",
        params=("cpe_part", "cpe_vendor", "cpe_product"),
        sql="""SELECT v.cve_id, c.config_ordinal, vs.criterion_path, vs.cpe_uri,
       vs.version_start_incl, vs.version_start_excl, vs.version_end_incl, vs.version_end_excl
FROM software s
JOIN vuln_software vs ON vs.software_id = s.software_id
JOIN applicability_config c ON c.config_id = vs.config_id
JOIN vulnerability v ON v.vuln_id = c.vuln_id
WHERE s.cpe_part = '{cpe_part}' AND s.cpe_vendor = '{cpe_vendor}'
  AND s.cpe_product = '{cpe_product}' AND vs.vulnerable_flag = 'Y'
ORDER BY v.cve_id, c.config_ordinal, vs.criterion_path""",
    ),
    "r08_assignments": ReportSpec(
        id="r08_assignments",
        category="Joins (5 to 8)",
        title="8. Analyst Assignments and Tasks",
        description="Lists all remediation tasks, keeping unassigned tasks via LEFT JOIN.",
        source_ref="sql/05_queries/02_join_queries.sql",
        sql="""SELECT r.remediation_id, v.cve_id, a.analyst_name,
       TO_CHAR(r.assigned_date, 'YYYY-MM-DD') AS assigned_date,
       TO_CHAR(r.due_date, 'YYYY-MM-DD') AS due_date,
       r.status
FROM remediation r
LEFT JOIN analyst a ON a.analyst_id = r.analyst_id
JOIN asset_vulnerability f ON f.asset_vuln_id = r.asset_vuln_id
JOIN vulnerability v ON v.vuln_id = f.vuln_id
ORDER BY a.analyst_name NULLS LAST, r.due_date NULLS LAST, r.remediation_id""",
    ),
    "r09_verified_exposure": ReportSpec(
        id="r09_verified_exposure",
        category="Aggregates (9 to 12)",
        title="9. Assets by Verified Unresolved Exposure",
        description="Counts only VERIFIED findings in OPEN or IN_PROGRESS state.",
        source_ref="sql/05_queries/03_aggregate_queries.sql",
        sql="""SELECT a.asset_name, COUNT(f.asset_vuln_id) AS verified_unresolved
FROM asset a
LEFT JOIN v_unresolved_vulnerabilities f
  ON f.asset_id = a.asset_id AND f.verification_status = 'VERIFIED'
GROUP BY a.asset_id, a.asset_name
ORDER BY verified_unresolved DESC, a.asset_name""",
    ),
    "r10_avg_cvss_by_vendor": ReportSpec(
        id="r10_avg_cvss_by_vendor",
        category="Aggregates (9 to 12)",
        title="10. Mean CVSS Score per Vendor and Version",
        description="Counts each scored CVE once per vendor, separated by CVSS version.",
        source_ref="sql/05_queries/03_aggregate_queries.sql",
        sql="""WITH vendor_cve AS (
    SELECT DISTINCT s.cpe_vendor, c.vuln_id
    FROM software s
    JOIN vuln_software vs ON vs.software_id = s.software_id
    JOIN applicability_config c ON c.config_id = vs.config_id
    WHERE vs.vulnerable_flag = 'Y'
)
SELECT x.cpe_vendor, v.cvss_version, ROUND(AVG(v.cvss_score), 2) AS avg_cvss,
       COUNT(v.cvss_score) AS scored_cves
FROM vendor_cve x JOIN vulnerability v ON v.vuln_id = x.vuln_id
WHERE v.cvss_score IS NOT NULL
GROUP BY x.cpe_vendor, v.cvss_version
ORDER BY x.cpe_vendor, v.cvss_version""",
    ),
    "r11_assets_over_five": ReportSpec(
        id="r11_assets_over_five",
        category="Aggregates (9 to 12)",
        title="11. Assets With More Than Five Unresolved Findings",
        description="HAVING filter including pending review findings.",
        source_ref="sql/05_queries/03_aggregate_queries.sql",
        sql="""SELECT asset_name, COUNT(*) AS unresolved_findings
FROM v_unresolved_vulnerabilities
GROUP BY asset_id, asset_name HAVING COUNT(*) > 5
ORDER BY unresolved_findings DESC, asset_name""",
    ),
    "r12_department_completion": ReportSpec(
        id="r12_department_completion",
        category="Aggregates (9 to 12)",
        title="12. Task Completion Rate by Department",
        description="Percent of tasks completed per asset department.",
        source_ref="sql/05_queries/03_aggregate_queries.sql",
        sql="""SELECT NVL(a.department, 'UNSPECIFIED') AS department, COUNT(*) AS task_count,
       ROUND(100 * AVG(CASE WHEN r.status = 'COMPLETED' THEN 1 ELSE 0 END), 1) AS completion_pct
FROM v_remediation_summary r JOIN asset a ON a.asset_id = r.asset_id
GROUP BY NVL(a.department, 'UNSPECIFIED')
ORDER BY department""",
    ),
    "r13_above_mean_cvss": ReportSpec(
        id="r13_above_mean_cvss",
        category="Subqueries (13 to 16)",
        title="13. CVEs Above Overall Mean CVSS Score",
        description="Compares each scored CVE to the arithmetic mean of stored non-null CVSS scores.",
        source_ref="sql/05_queries/04_subquery_queries.sql",
        sql="""SELECT cve_id, cvss_version, cvss_score FROM vulnerability
WHERE cvss_score > (SELECT AVG(cvss_score) FROM vulnerability)
ORDER BY cvss_score DESC, cve_id""",
    ),
    "r14_assets_without_findings": ReportSpec(
        id="r14_assets_without_findings",
        category="Subqueries (13 to 16)",
        title="14. Assets Without Findings",
        description="Assets that currently have no rows in ASSET_VULNERABILITY.",
        source_ref="sql/05_queries/04_subquery_queries.sql",
        sql="""SELECT a.asset_name FROM asset a
WHERE NOT EXISTS (SELECT 1 FROM asset_vulnerability f WHERE f.asset_id = a.asset_id)
ORDER BY a.asset_name""",
    ),
    "r15_unassigned_analysts": ReportSpec(
        id="r15_unassigned_analysts",
        category="Subqueries (13 to 16)",
        title="15. Analysts Without Assigned Tasks",
        description="Analysts who currently have zero rows in REMEDIATION.",
        source_ref="sql/05_queries/04_subquery_queries.sql",
        sql="""SELECT a.analyst_name, a.email FROM analyst a
WHERE NOT EXISTS (SELECT 1 FROM remediation r WHERE r.analyst_id = a.analyst_id)
ORDER BY a.analyst_name, a.email""",
    ),
    "r16_findings_without_tasks": ReportSpec(
        id="r16_findings_without_tasks",
        category="Subqueries (13 to 16)",
        title="16. Unresolved Findings Without Remediation Tasks",
        description="Unresolved findings that have no matching row in REMEDIATION.",
        source_ref="sql/05_queries/04_subquery_queries.sql",
        sql="""SELECT f.asset_name, f.cve_id, f.verification_status
FROM v_unresolved_vulnerabilities f
WHERE NOT EXISTS (SELECT 1 FROM remediation r WHERE r.asset_vuln_id = f.asset_vuln_id)
ORDER BY f.asset_name, f.cve_id""",
    ),
    "r17_exposure_rank": ReportSpec(
        id="r17_exposure_rank",
        category="Advanced (17 to 20)",
        title="17. Asset Exposure Rank (DENSE_RANK)",
        description="Ranks assets by unresolved findings and overdue tasks, keeping ties.",
        source_ref="sql/05_queries/05_advanced_queries.sql",
        sql="""SELECT asset_name, unresolved_findings, overdue_tasks, pending_review,
       DENSE_RANK() OVER (ORDER BY unresolved_findings DESC, overdue_tasks DESC) AS exposure_rank
FROM v_asset_risk_summary
ORDER BY exposure_rank, asset_name""",
    ),
    "r18_prod_critical_open": ReportSpec(
        id="r18_prod_critical_open",
        category="Advanced (17 to 20)",
        title="18. Critical Open Findings in Production",
        description="Unresolved CRITICAL findings on PRODUCTION assets.",
        source_ref="sql/05_queries/05_advanced_queries.sql",
        sql="""SELECT asset_name, cve_id, cvss_version, cvss_score, verification_status
FROM v_unresolved_vulnerabilities
WHERE environment = 'PRODUCTION' AND severity = 'CRITICAL'
ORDER BY asset_name, cve_id""",
    ),
    "r19_overdue_tasks": ReportSpec(
        id="r19_overdue_tasks",
        category="Advanced (17 to 20)",
        title="19. Overdue Remediation Tasks",
        description="Incomplete tasks past their calendar due date.",
        source_ref="sql/05_queries/05_advanced_queries.sql",
        sql="""SELECT remediation_id, cve_id, analyst_name, status,
       TO_CHAR(due_date, 'YYYY-MM-DD') AS due_date,
       TRUNC(SYSDATE) - TRUNC(due_date) AS days_overdue
FROM v_remediation_summary WHERE is_overdue = 1
ORDER BY days_overdue DESC, remediation_id""",
    ),
    "r20_portfolio_summary": ReportSpec(
        id="r20_portfolio_summary",
        category="Advanced (17 to 20)",
        title="20. Portfolio Summary",
        description="Independent counts at each entity's own grain from DUAL.",
        source_ref="sql/05_queries/05_advanced_queries.sql",
        sql="""SELECT
    (SELECT COUNT(*) FROM vulnerability) AS cves,
    (SELECT COUNT(*) FROM vulnerability WHERE severity = 'CRITICAL') AS critical_cves,
    (SELECT COUNT(*) FROM asset) AS assets,
    (SELECT COUNT(*) FROM asset_vulnerability) AS findings,
    (SELECT COUNT(*) FROM v_unresolved_vulnerabilities) AS unresolved_findings,
    (SELECT COUNT(*) FROM v_unresolved_vulnerabilities
        WHERE verification_status = 'PENDING') AS unresolved_pending_review,
    (SELECT COUNT(*) FROM v_remediation_summary WHERE is_overdue = 1) AS overdue_tasks
FROM dual""",
    ),
}


def list_reports() -> list[dict[str, Any]]:
    return [
        {
            "id": spec.id,
            "category": spec.category,
            "title": spec.title,
            "description": spec.description,
            "params": list(spec.params),
            "source_ref": spec.source_ref,
        }
        for spec in REPORTS.values()
    ]


def _validate_report_params(spec: ReportSpec, params: dict[str, str]) -> dict[str, str]:
    validated: dict[str, str] = {}
    for key in spec.params:
        raw = params.get(key, "").strip()
        if not raw:
            raise OracleReadError(f"Missing required parameter: {key}")
        if key == "cve_id":
            if not CVE_ID_RE.fullmatch(raw):
                raise OracleReadError("Parameter cve_id must match CVE-YYYY-NNNN.")
        elif key == "cpe_part":
            if raw not in {"a", "h", "o"}:
                raise OracleReadError("Parameter cpe_part must be a, h, or o.")
        else:
            if not SAFE_TOKEN_RE.fullmatch(raw):
                raise OracleReadError(f"Parameter {key} contains unsupported characters.")
        validated[key] = raw
    return validated


def run_report(
    report_id: str,
    params: dict[str, str] | None = None,
    container: str | None = None,
) -> dict[str, Any]:
    """Execute one allowlisted read-only CVMS view or report via DBMS_SQL."""
    spec = REPORTS.get(report_id)
    if spec is None:
        raise OracleReadError(f"Unknown report identifier: {report_id}")

    safe_params = _validate_report_params(spec, params or {})
    query_sql = spec.sql.format(**safe_params)
    # Escape single quotes for safe embedding inside PL/SQL string literal.
    plsql_sql = query_sql.replace("'", "''")

    block = (
        "DECLARE\n"
        # Variable declarations must precede local subprogram definitions in PL/SQL.
        + f"""  v_sql     VARCHAR2(32767) := '{plsql_sql}';
  v_cur     INTEGER := NULL;
  v_col_cnt INTEGER;
  v_desc    DBMS_SQL.DESC_TAB;
  v_str     VARCHAR2(4000);
  v_num     NUMBER;
  v_dt      DATE;
  v_status  INTEGER;
  v_hdr     VARCHAR2(32767) := '';
  v_row     VARCHAR2(32767);
"""
        + _PLSQL_JSON_HELPERS
        + """BEGIN
  v_cur := DBMS_SQL.OPEN_CURSOR;
  DBMS_SQL.PARSE(v_cur, v_sql, DBMS_SQL.NATIVE);
  DBMS_SQL.DESCRIBE_COLUMNS(v_cur, v_col_cnt, v_desc);
  FOR i IN 1 .. v_col_cnt LOOP
    IF i > 1 THEN
      v_hdr := v_hdr || ',';
    END IF;
    v_hdr := v_hdr || jstr(LOWER(v_desc(i).col_name));
    IF v_desc(i).col_type = 2 THEN
      DBMS_SQL.DEFINE_COLUMN(v_cur, i, v_num);
    ELSIF v_desc(i).col_type = 12 THEN
      DBMS_SQL.DEFINE_COLUMN(v_cur, i, v_dt);
    ELSE
      DBMS_SQL.DEFINE_COLUMN(v_cur, i, v_str, 4000);
    END IF;
  END LOOP;
  emit_raw('{"t":"columns","cols":[' || v_hdr || ']}');
  v_status := DBMS_SQL.EXECUTE(v_cur);
  WHILE DBMS_SQL.FETCH_ROWS(v_cur) > 0 LOOP
    v_row := '';
    FOR i IN 1 .. v_col_cnt LOOP
      IF i > 1 THEN
        v_row := v_row || ',';
      END IF;
      IF v_desc(i).col_type = 2 THEN
        DBMS_SQL.COLUMN_VALUE(v_cur, i, v_num);
        v_row := v_row || jnum(v_num);
      ELSIF v_desc(i).col_type = 12 THEN
        DBMS_SQL.COLUMN_VALUE(v_cur, i, v_dt);
        IF v_dt IS NULL THEN
          v_row := v_row || 'null';
        ELSE
          v_row := v_row || jstr(TO_CHAR(v_dt, 'YYYY-MM-DD'));
        END IF;
      ELSE
        DBMS_SQL.COLUMN_VALUE(v_cur, i, v_str);
        v_row := v_row || jstr(v_str);
      END IF;
    END LOOP;
    emit_raw('{"t":"row","vals":[' || v_row || ']}');
  END LOOP;
  DBMS_SQL.CLOSE_CURSOR(v_cur);
EXCEPTION
  WHEN OTHERS THEN
    IF v_cur IS NOT NULL AND DBMS_SQL.IS_OPEN(v_cur) THEN
      DBMS_SQL.CLOSE_CURSOR(v_cur);
    END IF;
    RAISE;
END;
/
"""
    )

    target = container or os.environ.get("CVMS_ORACLE_CONTAINER", DEFAULT_CONTAINER)
    records = _run_sqlplus_script(block, target)
    columns: list[str] = []
    rows: list[list[Any]] = []
    for rec in records:
        if rec.get("t") == "columns":
            columns = rec.get("cols", [])
        elif rec.get("t") == "row":
            rows.append(rec.get("vals", []))

    return {
        "report": {
            "id": spec.id,
            "category": spec.category,
            "title": spec.title,
            "description": spec.description,
            "source_ref": spec.source_ref,
            "params": safe_params,
        },
        "columns": columns,
        "rows": rows,
        "row_count": len(rows),
        "executed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
