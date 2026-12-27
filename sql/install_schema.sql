WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK
SET DEFINE OFF

DECLARE
    table_count NUMBER;
BEGIN
    SELECT COUNT(*) INTO table_count FROM user_tables;
    IF table_count <> 0 THEN
        RAISE_APPLICATION_ERROR(-20001, 'Use a fresh CVMS schema. No existing tables were changed.');
    END IF;
END;
/

CREATE TABLE asset (
    asset_id NUMBER(10) NOT NULL CONSTRAINT pk_asset PRIMARY KEY,
    asset_name VARCHAR2(100) NOT NULL CONSTRAINT uq_asset_name UNIQUE,
    asset_type VARCHAR2(40) NOT NULL
);

CREATE TABLE software (
    software_id NUMBER(10) NOT NULL CONSTRAINT pk_software PRIMARY KEY,
    vendor VARCHAR2(80) NOT NULL,
    product_name VARCHAR2(100) NOT NULL,
    CONSTRAINT uq_vendor_product UNIQUE (vendor, product_name)
);

CREATE TABLE vulnerability (
    vulnerability_id NUMBER(10) NOT NULL CONSTRAINT pk_vulnerability PRIMARY KEY,
    reference_code VARCHAR2(30) NOT NULL CONSTRAINT uq_vuln_reference UNIQUE,
    title VARCHAR2(200) NOT NULL,
    severity VARCHAR2(10) NOT NULL,
    cvss_score NUMBER(3,1),
    CONSTRAINT ck_cvss CHECK (cvss_score BETWEEN 0 AND 10),
    CONSTRAINT ck_vuln_severity CHECK (severity IN ('NONE','LOW','MEDIUM','HIGH','CRITICAL'))
);

CREATE TABLE asset_software (
    installation_id NUMBER(10) NOT NULL CONSTRAINT pk_asset_software PRIMARY KEY,
    asset_id NUMBER(10) NOT NULL,
    software_id NUMBER(10) NOT NULL,
    installed_version VARCHAR2(40) NOT NULL,
    CONSTRAINT fk_install_asset FOREIGN KEY (asset_id) REFERENCES asset (asset_id),
    CONSTRAINT fk_install_software FOREIGN KEY (software_id) REFERENCES software (software_id),
    CONSTRAINT uq_asset_software UNIQUE (asset_id, software_id)
);

CREATE TABLE finding (
    finding_id NUMBER(10) NOT NULL CONSTRAINT pk_finding PRIMARY KEY,
    asset_id NUMBER(10) NOT NULL,
    vulnerability_id NUMBER(10) NOT NULL,
    found_on DATE DEFAULT SYSDATE NOT NULL,
    status VARCHAR2(15) DEFAULT 'OPEN' NOT NULL,
    priority VARCHAR2(10) DEFAULT 'NORMAL' NOT NULL,
    updated_on DATE DEFAULT SYSDATE NOT NULL,
    CONSTRAINT ck_priority CHECK (priority IN ('NORMAL','URGENT')),
    CONSTRAINT fk_finding_asset FOREIGN KEY (asset_id) REFERENCES asset (asset_id),
    CONSTRAINT fk_finding_vuln FOREIGN KEY (vulnerability_id) REFERENCES vulnerability (vulnerability_id),
    CONSTRAINT uq_asset_vulnerability UNIQUE (asset_id, vulnerability_id),
    CONSTRAINT ck_finding_status CHECK (status IN ('OPEN','IN_PROGRESS','RESOLVED'))
);

CREATE TABLE remediation (
    remediation_id NUMBER(10) NOT NULL CONSTRAINT pk_remediation PRIMARY KEY,
    finding_id NUMBER(10) NOT NULL,
    action_note VARCHAR2(300) NOT NULL,
    action_date DATE DEFAULT SYSDATE NOT NULL,
    CONSTRAINT fk_remediation_finding FOREIGN KEY (finding_id) REFERENCES finding (finding_id)
);
