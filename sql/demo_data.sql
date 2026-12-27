WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK
SET DEFINE OFF

-- Fictional records, not reports about actual software products.
INSERT INTO asset VALUES (1, 'Web Server', 'SERVER');
INSERT INTO asset VALUES (2, 'Lab PC', 'WORKSTATION');
INSERT INTO software VALUES (1, 'DemoSoft', 'Demo Web Service');
INSERT INTO software VALUES (2, 'DemoSoft', 'Demo Document Reader');
INSERT INTO vulnerability VALUES (1, 'DEMO-001', 'Outdated demo web service', 'CRITICAL', 9.8);
INSERT INTO vulnerability VALUES (2, 'DEMO-002', 'Outdated demo document reader', 'MEDIUM', 5.5);
INSERT INTO vulnerability VALUES (3, 'DEMO-003', 'Missing demo security update', 'LOW', 3.1);
INSERT INTO asset_software VALUES (1, 1, 1, '1.0');
INSERT INTO asset_software VALUES (2, 2, 2, '2.1');
INSERT INTO asset_software VALUES (3, 2, 1, '1.0');
INSERT INTO finding (finding_id, asset_id, vulnerability_id, found_on, status) VALUES (1, 1, 1, DATE '2026-12-01', 'OPEN');
INSERT INTO finding (finding_id, asset_id, vulnerability_id, found_on, status) VALUES (2, 2, 1, DATE '2026-12-01', 'IN_PROGRESS');
INSERT INTO finding (finding_id, asset_id, vulnerability_id, found_on, status) VALUES (3, 2, 2, DATE '2026-12-02', 'RESOLVED');
INSERT INTO remediation VALUES (1, 2, 'Scheduled the upgrade.', DATE '2026-12-02');
INSERT INTO remediation VALUES (2, 3, 'Upgraded the reader and checked the version.', DATE '2026-12-03');
COMMIT;
