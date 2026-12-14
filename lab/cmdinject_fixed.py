"""
Versão corrigida do laboratório de command injection.

Correções aplicadas:
1. Validar a entrada com allowlist (apenas host/IP).
2. Passar o comando como lista de argumentos, com shell=False.
3. Nunca juntar a entrada do usuário numa string de shell.

Este arquivo é a referência de correção para a skill vulnerability-analysis.
"""

from __future__ import annotations

import re
import subprocess

HOST_PATTERN = re.compile(r"^[A-Za-z0-9.\-]+$")


def is_valid_host(host: str) -> bool:
    """Allowlist simples: letras, dígitos, ponto e hífen."""
    return bool(HOST_PATTERN.fullmatch(host))


def build_command(host: str) -> list[str]:
    """Comando como lista: cada item é um argumento, nunca texto de shell."""
    return ["echo", "checking", host]


def check_host(host: str) -> subprocess.CompletedProcess[str] | None:
    """Checagem corrigida: valida a entrada e não usa shell."""
    if not is_valid_host(host):
        return None
    return subprocess.run(
        build_command(host),
        shell=False,
        capture_output=True,
        text=True,
    )


if __name__ == "__main__":
    import os

    separator = "&" if os.name == "nt" else ";"
    payload = f"127.0.0.1 {separator} echo INJETADO"

    print("Entrada válida:", check_host("127.0.0.1"))
    print("Entrada maliciosa aceita?", is_valid_host(payload))
    print("Comando montado:", build_command(payload))
