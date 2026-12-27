"""Route and trigger integration tests on the SQLite demo."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["CVMS_DB"] = "sqlite"

import db
from app import app
from importer import normalize

def payload(score):
    return {"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","descriptions":[{"lang":"en","value":"Synthetic test record"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":score}}]}}}]}

class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "test.db"
        self.patch = patch.object(db,"DB_PATH",str(self.db_path))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        db.initialize()
        self.client = app.test_client()

    def read(self, query):
        with db.connect() as con:
            return con.execute(query).fetchall()

    def test_dashboard_and_create_inventory(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.client.post("/add/asset", data={"asset_name":"Demo Laptop","asset_type":"WORKSTATION"})
        self.client.post("/add/software", data={"vendor":"Demo","product_name":"Test App"})
        self.client.post("/add/asset_software", data={"asset_id":"3","software_id":"3","installed_version":"1.0"})
        self.assertEqual(self.read("SELECT installed_version FROM asset_software WHERE asset_id=3"), [("1.0",)])

    def test_nvd_import_idempotent_and_no_automatic_findings(self):
        records = normalize(payload(9))
        with patch("app.fetch_cves", return_value=records):
            self.assertIn(b"1 inserted", self.client.post("/import",follow_redirects=True).data)
            self.assertIn(b"1 unchanged", self.client.post("/import",follow_redirects=True).data)
        self.assertEqual(self.read("SELECT COUNT(*) FROM vulnerability WHERE reference_code='CVE-2026-12345'"),[(1,)])
        self.assertEqual(self.read("SELECT COUNT(*) FROM finding"),[(3,)])
        self.client.post("/add/finding",data={"asset_id":"1","vulnerability_id":"4"})
        self.assertEqual(self.read("SELECT priority,status FROM finding WHERE finding_id=4"),[("URGENT","OPEN")])
        with patch("app.fetch_cves", return_value=normalize(payload(8.9))):
            self.assertIn(b"1 updated",self.client.post("/import",follow_redirects=True).data)
        self.assertEqual(self.read("SELECT priority,status FROM finding WHERE finding_id=4"),[("NORMAL","OPEN")])

    def test_remediation_and_explicit_resolution(self):
        self.client.post("/add/remediation",data={"finding_id":"1","action_note":"Patch applied"})
        self.assertEqual(self.read("SELECT status FROM finding WHERE finding_id=1"),[("IN_PROGRESS",)])
        self.client.post("/status",data={"finding_id":"1","status":"RESOLVED"})
        self.assertEqual(self.read("SELECT status FROM finding WHERE finding_id=1"),[("RESOLVED",)])
        self.client.post("/add/remediation",data={"finding_id":"1","action_note":"Retest"})
        self.assertEqual(self.read("SELECT status FROM finding WHERE finding_id=1"),[("RESOLVED",)])

    def test_database_severity_threshold(self):
        with db.connect() as con:
            con.execute("UPDATE vulnerability SET cvss_score=9.0, severity='LOW' WHERE vulnerability_id=2")
        self.assertEqual(self.read("SELECT severity FROM vulnerability WHERE vulnerability_id=2"),[("CRITICAL",)])
        self.assertEqual(self.read("SELECT priority FROM finding WHERE vulnerability_id=2"),[("URGENT",)])
        self.assertEqual(normalize({"vulnerabilities":[{"cve":{"id":"CVE-2026-67890"}}]}),[])

    def test_multipage_routes_and_docs(self):
        for route in ("/", "/vulnerabilities", "/findings", "/inventory", "/remediation", "/architecture", "/docs/CVMS-6-Table-Chen-ERD.svg"):
            with self.subTest(route=route):
                res = self.client.get(route)
                self.assertEqual(res.status_code, 200)
                res.close()
        res = self.client.post("/add/asset", data={"asset_name": "Edge FW", "asset_type": "NETWORK_DEVICE", "next": "/inventory"})
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers["Location"].endswith("/inventory"))

    def test_remove_asset_cascades_and_never_crashes(self):
        # Asset 1 has installations, findings, and remediation records in demo_data.sql.
        res = self.client.post("/delete/asset", data={"asset_id": "1", "next": "/inventory"}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Asset removed", res.data)
        self.assertEqual(self.read("SELECT COUNT(*) FROM asset WHERE asset_id=1"), [(0,)])
        self.assertEqual(self.read("SELECT COUNT(*) FROM asset_software WHERE asset_id=1"), [(0,)])
        self.assertEqual(self.read("SELECT COUNT(*) FROM finding WHERE asset_id=1"), [(0,)])

        # Remove remaining assets so all asset-dependent tables are empty.
        for aid in self.read("SELECT asset_id FROM asset"):
            self.client.post("/delete/asset", data={"asset_id": str(aid[0]), "next": "/inventory"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM asset"), [(0,)])

        # Every page must still render 200 OK with empty asset/finding/remediation tables.
        for route in ("/", "/vulnerabilities", "/findings", "/inventory", "/remediation", "/architecture"):
            with self.subTest(empty_route=route):
                self.assertEqual(self.client.get(route).status_code, 200)

        # Adding an asset after deleting all assets must work cleanly.
        self.client.post("/add/asset", data={"asset_name": "Fresh Host", "asset_type": "SERVER"})
        self.assertEqual(self.read("SELECT asset_id, asset_name FROM asset"), [(1, "Fresh Host")])

        # Deleting a non-existent or invalid asset ID must not crash.
        for bad_id in ("9999", "0", "abc", ""):
            resp = self.client.post("/delete/asset", data={"asset_id": bad_id, "next": "/inventory"}, follow_redirects=True)
            self.assertEqual(resp.status_code, 200)

    def test_no_third_party_ui_libraries_in_templates(self):
        for route in ("/", "/vulnerabilities", "/findings", "/inventory", "/remediation", "/architecture"):
            html = self.client.get(route).get_data(as_text=True)
            for forbidden in ("vendor/", "chart.umd", "d3.min", "lucide", "data-lucide", "bootstrap", "tailwind"):
                self.assertNotIn(forbidden, html, f"{forbidden} found in {route}")

    def test_full_crud_and_validation(self):
        # Manual vulnerability add + update (verifying severity & priority refresh triggers) + delete.
        res = self.client.post(
            "/add/vulnerability",
            data={"reference_code": "local-100", "title": "Custom local issue", "cvss_score": "5.0", "next": "/vulnerabilities"},
            follow_redirects=True,
        )
        self.assertIn(b"Record added.", res.data)
        self.assertEqual(
            self.read("SELECT reference_code, severity FROM vulnerability WHERE vulnerability_id=4"),
            [("LOCAL-100", "MEDIUM")],
        )
        self.client.post("/add/finding", data={"asset_id": "1", "vulnerability_id": "4", "next": "/findings"})
        self.assertEqual(self.read("SELECT priority FROM finding WHERE finding_id=4"), [("NORMAL",)])

        # Updating CVSS >= 9.0 triggers both severity -> CRITICAL and finding priority -> URGENT.
        res = self.client.post(
            "/update/vulnerability",
            data={"vulnerability_id": "4", "title": "Escalated local issue", "cvss_score": "9.4", "next": "/vulnerabilities"},
            follow_redirects=True,
        )
        self.assertIn(b"Record updated.", res.data)
        self.assertEqual(
            self.read("SELECT title, severity, cvss_score FROM vulnerability WHERE vulnerability_id=4"),
            [("Escalated local issue", "CRITICAL", 9.4)],
        )
        self.assertEqual(self.read("SELECT priority FROM finding WHERE finding_id=4"), [("URGENT",)])

        # Invalid CVSS score rejected cleanly.
        bad = self.client.post(
            "/add/vulnerability",
            data={"reference_code": "BAD-1", "title": "Out of range", "cvss_score": "11.5"},
            follow_redirects=True,
        )
        self.assertIn(b"CVSS score must be between 0.0 and 10.0.", bad.data)

        # Empty select box produces friendly validation message instead of int() error.
        empty_id = self.client.post(
            "/add/finding",
            data={"asset_id": "", "vulnerability_id": "1"},
            follow_redirects=True,
        )
        self.assertIn(b"Select a valid record.", empty_id.data)

        # Update asset, software, installation, remediation.
        self.client.post("/update/asset", data={"asset_id": "1", "asset_name": "Web Server 01", "asset_type": "SERVER"})
        self.client.post("/update/software", data={"software_id": "1", "vendor": "DemoSoft", "product_name": "Demo HTTP"})
        self.client.post("/update/asset_software", data={"installation_id": "1", "installed_version": "1.2"})
        self.client.post("/update/remediation", data={"remediation_id": "1", "action_note": "Patched and verified."})
        self.assertEqual(self.read("SELECT asset_name FROM asset WHERE asset_id=1"), [("Web Server 01",)])
        self.assertEqual(self.read("SELECT product_name FROM software WHERE software_id=1"), [("Demo HTTP",)])
        self.assertEqual(self.read("SELECT installed_version FROM asset_software WHERE installation_id=1"), [("1.2",)])
        self.assertEqual(self.read("SELECT action_note FROM remediation WHERE remediation_id=1"), [("Patched and verified.",)])

        # Delete remediation, finding, installation, software, vulnerability.
        self.client.post("/delete/remediation", data={"remediation_id": "1"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM remediation WHERE remediation_id=1"), [(0,)])
        self.client.post("/delete/finding", data={"finding_id": "4"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM finding WHERE finding_id=4"), [(0,)])
        self.client.post("/delete/asset_software", data={"installation_id": "1"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM asset_software WHERE installation_id=1"), [(0,)])
        self.client.post("/delete/software", data={"software_id": "2"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM software WHERE software_id=2"), [(0,)])
        self.client.post("/delete/vulnerability", data={"vulnerability_id": "4"})
        self.assertEqual(self.read("SELECT COUNT(*) FROM vulnerability WHERE vulnerability_id=4"), [(0,)])

if __name__ == "__main__":
    unittest.main()
