-- 1. Unresolved findings and their severity.
SELECT a.asset_name, v.reference_code, v.title, v.severity, f.status
FROM finding f
JOIN asset a ON a.asset_id = f.asset_id
JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
WHERE f.status IN ('OPEN','IN_PROGRESS')
ORDER BY a.asset_name, v.reference_code;

-- 2. Inventory: installed products and versions.
SELECT a.asset_name, s.vendor, s.product_name, i.installed_version
FROM asset_software i
JOIN asset a ON a.asset_id = i.asset_id
JOIN software s ON s.software_id = i.software_id
ORDER BY a.asset_name, s.product_name;

-- 3. Remediation notes for recorded findings.
SELECT f.finding_id, a.asset_name, v.reference_code, r.action_date, r.action_note
FROM remediation r
JOIN finding f ON f.finding_id = r.finding_id
JOIN asset a ON a.asset_id = f.asset_id
JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
ORDER BY f.finding_id, r.action_date, r.remediation_id;
