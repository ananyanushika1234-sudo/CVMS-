-- Equivalent classroom demo triggers (SQLite syntax, not Oracle SQL*Plus).
CREATE TRIGGER cvss_insert AFTER INSERT ON vulnerability
WHEN NEW.cvss_score IS NOT NULL
BEGIN
    UPDATE vulnerability SET severity = CASE
        WHEN NEW.cvss_score >= 9 THEN 'CRITICAL'
        WHEN NEW.cvss_score >= 7 THEN 'HIGH'
        WHEN NEW.cvss_score >= 4 THEN 'MEDIUM'
        WHEN NEW.cvss_score > 0 THEN 'LOW' ELSE 'NONE' END
    WHERE vulnerability_id = NEW.vulnerability_id;
END;
CREATE TRIGGER cvss_update AFTER UPDATE OF cvss_score, severity ON vulnerability
WHEN NEW.cvss_score IS NOT NULL AND NEW.severity <> (CASE
        WHEN NEW.cvss_score >= 9 THEN 'CRITICAL' WHEN NEW.cvss_score >= 7 THEN 'HIGH'
        WHEN NEW.cvss_score >= 4 THEN 'MEDIUM' WHEN NEW.cvss_score > 0 THEN 'LOW' ELSE 'NONE' END)
BEGIN
    UPDATE vulnerability SET severity = CASE
        WHEN NEW.cvss_score >= 9 THEN 'CRITICAL'
        WHEN NEW.cvss_score >= 7 THEN 'HIGH'
        WHEN NEW.cvss_score >= 4 THEN 'MEDIUM'
        WHEN NEW.cvss_score > 0 THEN 'LOW' ELSE 'NONE' END
    WHERE vulnerability_id = NEW.vulnerability_id;
END;
CREATE TRIGGER finding_insert AFTER INSERT ON finding
BEGIN
    UPDATE finding SET priority = CASE WHEN
        (SELECT cvss_score FROM vulnerability WHERE vulnerability_id = NEW.vulnerability_id) >= 9
        THEN 'URGENT' ELSE 'NORMAL' END, updated_on = CURRENT_TIMESTAMP
    WHERE finding_id = NEW.finding_id;
END;
CREATE TRIGGER finding_relink AFTER UPDATE OF vulnerability_id ON finding
BEGIN
    UPDATE finding SET priority = CASE WHEN
        (SELECT cvss_score FROM vulnerability WHERE vulnerability_id = NEW.vulnerability_id) >= 9
        THEN 'URGENT' ELSE 'NORMAL' END
    WHERE finding_id = NEW.finding_id;
END;
CREATE TRIGGER finding_timestamp AFTER UPDATE OF status, priority, vulnerability_id ON finding
BEGIN
    UPDATE finding SET updated_on = CURRENT_TIMESTAMP WHERE finding_id = NEW.finding_id;
END;
CREATE TRIGGER refresh_priority AFTER UPDATE OF cvss_score ON vulnerability
BEGIN
    UPDATE finding SET priority = CASE WHEN NEW.cvss_score >= 9 THEN 'URGENT' ELSE 'NORMAL' END
    WHERE vulnerability_id = NEW.vulnerability_id;
END;
CREATE TRIGGER remediation_progress AFTER INSERT ON remediation
BEGIN
    UPDATE finding SET status = 'IN_PROGRESS' WHERE finding_id = NEW.finding_id AND status = 'OPEN';
END;
