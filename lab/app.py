"""
Aplicação de laboratório intencionalmente vulnerável.

AVISO:
- Use somente em ambiente local/isolado.
- Este código contém SQL Injection e armazenamento de senha em texto claro
  de propósito, para servir de entrada à skill vulnerability-analysis.
- Não reutilize este código em produção.

Objetivo didático: mostrar como uma consulta montada por concatenação
permite bypass de autenticação.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("users.db")


def init_db(db_path: Path = DB_PATH) -> None:
    """Cria o banco e insere usuários fictícios."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE IF EXISTS users")
        conn.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            [
                ("admin", "admin123"),
                ("alice", "senha-forte"),
                ("bob", "bob123"),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def login(username: str, password: str, db_path: Path = DB_PATH) -> dict | None:
    """
    Login VULNERÁVEL DE PROPÓSITO.

    A consulta é montada por concatenação de strings. Um valor como
    "' OR '1'='1' --" altera a lógica da consulta e pode bypassar o login.
    """
    conn = sqlite3.connect(db_path)
    try:
        query = (
            "SELECT id, username FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        row = conn.execute(query).fetchone()
    finally:
        conn.close()

    if row is None:
        return None
    return {"id": row[0], "username": row[1]}


if __name__ == "__main__":
    init_db()
    print("Laboratório vulnerável pronto.")
    print("Banco:", DB_PATH)
    print("Login válido:", login("admin", "admin123"))
    print("Login inválido:", login("admin", "errada"))
    print("Tentativa de bypass:", login("' OR '1'='1' --", "x"))
