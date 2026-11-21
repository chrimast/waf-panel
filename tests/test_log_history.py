import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import main


class LogHistoryTests(unittest.TestCase):
    path = "/agent/api/logs_history"
    headers = {"Authorization": "Bearer fixture-token"}

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "test db #1"
        self.root.mkdir()
        self.enterContext(patch.dict(os.environ, {"WAF_AGENT_TOKEN": "fixture-token"}))
        self.enterContext(patch.object(main, "WAF_DB", str(self.root)))
        self.guards = [self.enterContext(patch.object(main, name, side_effect=AssertionError(name))) for name in (
            "_cleanup_expired_temporary_bans", "nginx_reload", "load_autoban_config", "_read_blacklist_file",
        )]
        # Leave the background cleanup loop out of request isolation tests.
        self.client = TestClient(main.app)
        self.addCleanup(self.client.close)
        self.prepare("attack_logs", """
            CREATE TABLE attack_logs (ip_id INTEGER, rule_id INTEGER, localtime TEXT, uri_id INTEGER, match_value_id INTEGER);
            INSERT INTO attack_logs VALUES
                (2, 1, '2026-03-01 08:00:00', 1, 1), (2, 1, '2026-03-02 08:00:00', 1, 1),
                (2, 2, '2026-03-03 08:00:00', 1, 1), (1, 1, '2026-03-04 08:00:00', 1, 1),
                (3, 1, '2026-03-04 08:00:00', 1, 1);
        """)
        self.prepare("ips", "CREATE TABLE ips (id INTEGER PRIMARY KEY, value TEXT); INSERT INTO ips VALUES (1,'192.0.2.1'), (2,'192.0.2.2'), (3,'192.0.2.3');")
        self.prepare("rules", "CREATE TABLE rules (id INTEGER PRIMARY KEY, value TEXT); INSERT INTO rules VALUES (1,'sql'), (2,'xss');")
        self.prepare("uris", "CREATE TABLE uris (id INTEGER PRIMARY KEY, value TEXT); INSERT INTO uris VALUES (1,'private-uri');")
        self.prepare("match_values", "CREATE TABLE match_values (id INTEGER PRIMARY KEY, value TEXT); INSERT INTO match_values VALUES (1,'private-match');")

    def prepare(self, name, sql):
        with closing(sqlite3.connect(self.root / f"{name}.db")) as db:
            db.executescript(sql)

    def get(self, query=""):
        return self.client.get(self.path + query, headers=self.headers)

    def test_auth_is_required(self):
        for headers in ({}, {"Authorization": "Bearer invalid"}):
            self.assertEqual(self.client.get(self.path, headers=headers).status_code, 401)
        self.assertEqual(self.get().status_code, 200)

    def test_pages_are_stable_and_only_return_defensive_aggregates(self):
        before = {file.name: file.read_bytes() for file in self.root.iterdir()}
        response = self.get("?page=1&limit=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            "page": 1, "limit": 1, "pages": 3, "total": 3,
            "data": [{"ip": "192.0.2.2", "count": 3, "rule": "sql, xss",
                      "first_seen": "2026-03-01 08:00:00", "last_seen": "2026-03-03 08:00:00"}],
        })
        self.assertEqual(self.get("?page=2&limit=1").json()["data"][0]["ip"], "192.0.2.1")
        self.assertEqual(self.get("?page=99&limit=1").json()["page"], 3)
        self.assertEqual(self.get("?page=3&limit=1").json()["data"][0]["ip"], "192.0.2.3")
        self.assertEqual(before, {file.name: file.read_bytes() for file in self.root.iterdir()})
        for guard in self.guards:
            guard.assert_not_called()

    def test_empty_history_and_invalid_pagination(self):
        self.prepare("attack_logs", "DELETE FROM attack_logs;")
        self.assertEqual(self.get("?page=2").json(), {"page": 1, "limit": 20, "pages": 1, "total": 0, "data": []})
        for query in ("?page=0", "?limit=0", "?limit=101", "?page=no"):
            self.assertEqual(self.get(query).status_code, 422)

    def test_missing_database_returns_stable_error_without_creating_files(self):
        missing = self.root / "rules.db"
        missing.unlink()
        response = self.get()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": True, "message": "Unable to read WAF log history"})
        self.assertFalse(missing.exists())
