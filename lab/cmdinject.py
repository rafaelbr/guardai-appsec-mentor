"""
Laboratório de command injection (intencionalmente vulnerável).

AVISO:
- Use somente em ambiente local/isolado.
- Monta um comando de shell por concatenação, de propósito.
- Não reutilize este código em produção.

Objetivo didático: mostrar como juntar entrada do usuário numa linha de comando
executada pelo shell permite rodar comandos extras (command injection).

O comando usado é `echo` (inofensivo) para o laboratório rodar em qualquer
máquina; a falha é o padrão de montagem, não o comando em si.
"""

from __future__ import annotations

import subprocess


def build_command(host: str) -> str:
    """Monta VULNERÁVEL DE PROPÓSITO: a entrada entra direto na linha do shell."""
    return f"echo checking {host}"


def check_host(host: str) -> subprocess.CompletedProcess[str]:
    """
    Executa a checagem VULNERÁVEL DE PROPÓSITO.

    Como o comando é entregue ao shell, um valor como "a & echo pwned" roda o
    segundo comando também.
    """
    return subprocess.run(
        build_command(host),
        shell=True,
        capture_output=True,
        text=True,
    )


if __name__ == "__main__":
    normal = check_host("127.0.0.1")
    print("Normal:", normal.stdout.strip())

    import os

    separator = "&" if os.name == "nt" else ";"
    injected = check_host(f"127.0.0.1 {separator} echo INJETADO")
    print("Com injeção:", injected.stdout.strip())
