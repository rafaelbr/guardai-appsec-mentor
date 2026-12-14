"""
Versão corrigida do aplicativo de laboratório.

Correções aplicadas:
1. Consulta parametrizada (evita SQL Injection).
2. Senhas armazenadas com PBKDF2-HMAC-SHA256 + salt (evita texto claro).
3. Comparação de hash com hmac.compare_digest (evita timing attack simples).

Este arquivo é a referência de correção para a skill vulnerability-analysis.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("users_fixed.db")
ITERATIONS = 210_000


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Gera salt e hash PBKDF2-HMAC-SHA256. Retorna (salt_hex, hash_hex)."""
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    """Verifica a senha comparando hashes em tempo constante."""
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(digest_hex)
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return hmac.compare_digest(actual, expected)


def init_db(db_path: Path = DB_PATH) -> None:
    """Cria o banco corrigido com senhas hasheadas."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE IF EXISTS users")
        conn.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        users = [
            ("admin", "admin123"),
            ("alice", "senha-forte"),
            ("bob", "bob123"),
        ]
        rows = []
        for username, password in users:
            salt_hex, digest_hex = hash_password(password)
            rows.append((username, salt_hex, digest_hex))
        conn.executemany(
            "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def login(username: str, password: str, db_path: Path = DB_PATH) -> dict | None:
    """Login corrigido: consulta parametrizada + verificação de hash."""
    conn = sqlite3.connect(db_path)
    try:
        query = "SELECT id, username, salt, password_hash FROM users WHERE username = ?"
        row = conn.execute(query, (username,)).fetchone()
    finally:
        conn.close()

    if row is None:
        return None

    user_id, username_db, salt_hex, digest_hex = row
    if not verify_password(password, salt_hex, digest_hex):
        return None
    return {"id": user_id, "username": username_db}


if __name__ == "__main__":
    init_db()
    print("Banco corrigido pronto.")
    print("Banco:", DB_PATH)
    print("Login válido:", login("admin", "admin123"))
    print("Login inválido:", login("admin", "errada"))
    print("Tentativa de bypass:", login("' OR '1'='1' --", "x"))
