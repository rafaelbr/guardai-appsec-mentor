"""Testes do laboratório de SQL Injection.

Execute de dentro da pasta lab:

    python -m unittest -v test_app

Ou da raiz do projeto:

    python -m unittest -v lab.test_app

Os testes usam bancos temporários e não deixam arquivos no repositório.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

try:
    from . import app, app_fixed
except ImportError:  # execução direta: python lab/test_app.py
    import app  # type: ignore
    import app_fixed  # type: ignore


class VulnerableAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "users.db"
        app.init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_login(self) -> None:
        result = app.login("admin", "admin123", self.db_path)
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_invalid_login(self) -> None:
        self.assertIsNone(app.login("admin", "errada", self.db_path))

    def test_sql_injection_bypasses_login(self) -> None:
        """Demonstra a falha: o payload altera a lógica da consulta."""
        result = app.login("' OR '1'='1' --", "x", self.db_path)
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_password_is_stored_in_plaintext(self) -> None:
        """Demonstra o segundo problema: senha em texto claro."""
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT password FROM users WHERE username = ?", ("admin",)
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row[0], "admin123")


class FixedAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "users_fixed.db"
        app_fixed.init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_login(self) -> None:
        result = app_fixed.login("admin", "admin123", self.db_path)
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_invalid_login(self) -> None:
        self.assertIsNone(app_fixed.login("admin", "errada", self.db_path))

    def test_sql_injection_does_not_bypass_login(self) -> None:
        """A consulta parametrizada trata o payload como texto literal."""
        result = app_fixed.login("' OR '1'='1' --", "x", self.db_path)
        self.assertIsNone(result)

    def test_password_is_not_stored_in_plaintext(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?", ("admin",)
            ).fetchone()
        finally:
            conn.close()
        self.assertNotEqual(row[0], "admin123")
        self.assertEqual(len(row[0]), 64)  # SHA-256 em hexadecimal


if __name__ == "__main__":
    unittest.main(verbosity=2)
