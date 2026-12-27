"""Oracle integration tests using one rollback-only transaction per test."""
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import oracledb

import db

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / "sql"


class RequestConnection:
    """Keep route cursors on the test transaction across HTTP requests."""

    def __init__(self, connection):
        self.cursor = connection.cursor

    def commit(self):
        # Only the test owns the transaction. A request cannot persist changes.
        pass

    def close(self):
        # The next request needs the same uncommitted state.
        pass


class OracleCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        secret = ROOT / ".cvms-xe-password"
        if secret.exists() and "CVMS_ORACLE_DSN" not in os.environ:
            oracledb.init_oracle_client()
            cls.connection = oracledb.connect(
                user="CVMS_LAB", password=secret.read_text(encoding="ascii").strip(),
                dsn="127.0.0.1:1521/XE",
            )
        else:
            db.initialize()
            cls.connection = db.connect()
        cls.addClassCleanup(cls.connection.close)

    def setUp(self):
        super().setUp()
        self.connection.autocommit = False
        self.addCleanup(self.connection.rollback)
        self.db = self.connection.cursor()
        self.addCleanup(self.db.close)
        self.db.execute("SELECT LOWER(table_name) FROM user_tables")
        self.assertEqual({name for name, in self.db}, set(db.TABLES))
        # DML only. DDL and the seed script's COMMIT would end the transaction.
        for table in reversed(db.TABLES):
            self.db.execute(f"DELETE FROM {table}")
        for line in (SQL / "demo_data.sql").read_text(encoding="utf-8").splitlines():
            if line.startswith("INSERT INTO "):
                self.db.execute(line.removesuffix(";"))
        connector = patch("app.connect", return_value=RequestConnection(self.connection))
        connector.start()
        self.addCleanup(connector.stop)
