WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK
SET DEFINE OFF

-- CVSS v3.x/v4.0: score determines severity.
CREATE OR REPLACE TRIGGER trg_cvss_severity
BEFORE INSERT OR UPDATE OF cvss_score, severity ON vulnerability
FOR EACH ROW
BEGIN
    IF :NEW.cvss_score IS NOT NULL THEN
        :NEW.severity := CASE
            WHEN :NEW.cvss_score >= 9 THEN 'CRITICAL'
            WHEN :NEW.cvss_score >= 7 THEN 'HIGH'
            WHEN :NEW.cvss_score >= 4 THEN 'MEDIUM'
            WHEN :NEW.cvss_score > 0 THEN 'LOW'
            ELSE 'NONE' END;
    END IF;
END;
/

-- Record priority for an affected asset, not for every asset.
CREATE OR REPLACE TRIGGER trg_finding_priority
BEFORE INSERT OR UPDATE ON finding
FOR EACH ROW
DECLARE
    v_score vulnerability.cvss_score%TYPE;
BEGIN
    IF INSERTING OR UPDATING('VULNERABILITY_ID') THEN
        SELECT cvss_score INTO v_score FROM vulnerability
        WHERE vulnerability_id = :NEW.vulnerability_id;
        :NEW.priority := CASE WHEN v_score >= 9 THEN 'URGENT' ELSE 'NORMAL' END;
    END IF;
    :NEW.updated_on := SYSDATE;
END;
/

-- Keep existing finding priorities in sync if a CVSS score changes.
CREATE OR REPLACE TRIGGER trg_refresh_priority
AFTER UPDATE OF cvss_score ON vulnerability
FOR EACH ROW
BEGIN
    UPDATE finding
    SET priority = CASE WHEN :NEW.cvss_score >= 9 THEN 'URGENT' ELSE 'NORMAL' END
    WHERE vulnerability_id = :NEW.vulnerability_id;
END;
/

-- Logging an action starts remediation; it never proves resolution.
CREATE OR REPLACE TRIGGER trg_remediation_progress
AFTER INSERT ON remediation
FOR EACH ROW
BEGIN
    UPDATE finding SET status = 'IN_PROGRESS'
    WHERE finding_id = :NEW.finding_id AND status = 'OPEN';
END;
/
