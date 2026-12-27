WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK
SET SERVEROUTPUT ON
-- Fresh seeded schema only. Roll back all temporary test data.
SAVEPOINT trigger_test;
DECLARE
    sev vulnerability.severity%TYPE;
    p finding.priority%TYPE;
    st finding.status%TYPE;
BEGIN
    INSERT INTO vulnerability (vulnerability_id, reference_code, title, severity, cvss_score)
    VALUES (98, 'DEMO-TRIGGER', 'Temporary trigger demonstration', 'LOW', 9.0);
    SELECT severity INTO sev FROM vulnerability WHERE vulnerability_id=98;
    IF sev <> 'CRITICAL' THEN RAISE_APPLICATION_ERROR(-20010,'Severity trigger failed'); END IF;
    INSERT INTO finding (finding_id, asset_id, vulnerability_id) VALUES (98, 1, 98);
    SELECT priority INTO p FROM finding WHERE finding_id=98;
    IF p <> 'URGENT' THEN RAISE_APPLICATION_ERROR(-20011,'Priority trigger failed'); END IF;
    INSERT INTO remediation (remediation_id, finding_id, action_note)
    VALUES (98, 98, 'Temporary test action');
    SELECT status INTO st FROM finding WHERE finding_id=98;
    IF st <> 'IN_PROGRESS' THEN RAISE_APPLICATION_ERROR(-20012,'Remediation trigger failed'); END IF;
    UPDATE vulnerability SET cvss_score=8.9 WHERE vulnerability_id=98;
    SELECT priority INTO p FROM finding WHERE finding_id=98;
    IF p <> 'NORMAL' THEN RAISE_APPLICATION_ERROR(-20013,'Priority refresh failed'); END IF;
    DBMS_OUTPUT.PUT_LINE('Severity, priority, remediation and refresh checks passed.');
END;
/
ROLLBACK TO trigger_test;
