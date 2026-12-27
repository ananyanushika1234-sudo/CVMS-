"""Exercise the relational model locally; Oracle has a separate SQL*Plus check."""
import re
import sqlite3
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / 'sql'
TABLES = {'asset', 'software', 'vulnerability', 'asset_software', 'finding', 'remediation'}


def translate(text):
    text = re.sub(r'(?mi)^(WHENEVER|SET DEFINE) .*\n', '', text)
    text = re.sub(r"\bDATE\s+'(\d{4}-\d{2}-\d{2})'", r"'\1'", text)
    return text.replace('SYSDATE', 'CURRENT_TIMESTAMP')


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA foreign_keys = ON')
        ddl = (SQL / 'install_schema.sql').read_text()
        self.db.executescript(translate(ddl[ddl.index('CREATE TABLE'):]))
        self.db.executescript('BEGIN;\n' + translate((SQL / 'demo_data.sql').read_text()))

    def test_exactly_six_tables_and_five_binary_relationships(self):
        names = {row[0] for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(names, TABLES)
        actual = {(table, fk[2]) for table in names
                  for fk in self.db.execute(f'PRAGMA foreign_key_list({table})')}
        self.assertEqual(actual, {('asset_software', 'asset'), ('asset_software', 'software'),
                                  ('finding', 'asset'), ('finding', 'vulnerability'),
                                  ('remediation', 'finding')})
        diagram = (ROOT / 'docs' / 'CVMS-6-Table-Chen-ERD.dot').read_text()
        self.assertEqual(set(re.findall(r'(?m)^  (\w+) \[shape=box', diagram)), names)
        relationships = set(re.findall(r'(?m)^  (\w+) \[shape=diamond', diagram))
        self.assertEqual(len(relationships), 5)
        edges = [frozenset(edge) for edge in
                 re.findall(r'(?m)^  (\w+) -- (\w+) \[', diagram)]
        mapped = set()
        for rel in relationships:
            endpoints = [next(iter(edge - {rel})) for edge in edges if rel in edge]
            self.assertEqual(len(endpoints), 2, rel)
            self.assertTrue(set(endpoints) <= names)
            mapped.add(frozenset(endpoints))
        self.assertEqual(mapped, {frozenset(pair) for pair in actual})

    def test_all_three_reports(self):
        sql = (SQL / 'reports.sql').read_text()
        results = [self.db.execute(query).fetchall() for query in sql.split(';') if query.strip()]
        self.assertEqual([len(rows) for rows in results], [2, 3, 2])

    def test_invalid_status_duplicate_and_orphan_are_rejected(self):
        for statement in (
            "INSERT INTO finding (finding_id,asset_id,vulnerability_id,found_on,status) VALUES (91, 1, 3, '2026-12-01', 'BROKEN')",
            "INSERT INTO finding (finding_id, asset_id, vulnerability_id) VALUES (92, 1, 1)",
            "INSERT INTO remediation (remediation_id, finding_id, action_note) VALUES (99, 999, 'Orphan')",
            "INSERT INTO asset_software VALUES (90, 1, 1, '9.9')",
        ):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(statement)

    def test_action_and_resolution(self):
        self.db.execute("INSERT INTO remediation (remediation_id, finding_id, action_note) VALUES (8, 1, 'Demo fix')")
        self.db.execute("UPDATE finding SET status='RESOLVED' WHERE finding_id=1")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM finding WHERE status='RESOLVED'").fetchone(), (2,))


if __name__ == '__main__':
    unittest.main()
