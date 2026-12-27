WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK
SET SERVEROUTPUT ON
DECLARE
    n NUMBER;
BEGIN
    SELECT COUNT(*) INTO n FROM user_tables;
    IF n <> 6 THEN RAISE_APPLICATION_ERROR(-20002, 'Expected six tables'); END IF;

    SELECT COUNT(*) INTO n FROM finding f
        JOIN asset a ON a.asset_id = f.asset_id
        JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
        WHERE f.status IN ('OPEN','IN_PROGRESS');
    IF n <> 2 THEN RAISE_APPLICATION_ERROR(-20003, 'Expected two unresolved demo findings'); END IF;

    BEGIN
        INSERT INTO finding (finding_id, asset_id, vulnerability_id) VALUES (99, 1, 1);
        RAISE_APPLICATION_ERROR(-20004, 'Duplicate finding accepted');
    EXCEPTION WHEN DUP_VAL_ON_INDEX THEN NULL;
    END;

    BEGIN
        INSERT INTO remediation (remediation_id, finding_id, action_note)
        VALUES (99, 999, 'Test orphan row');
        RAISE_APPLICATION_ERROR(-20005, 'Orphan remediation accepted');
    EXCEPTION WHEN OTHERS THEN
        IF SQLCODE <> -2291 THEN RAISE; END IF;
    END;

    DBMS_OUTPUT.PUT_LINE('CVMS six-table demo assertions passed.');
END;
/
