"""
Versão corrigida do laboratório de XSS armazenado.

Correções aplicadas:
1. Escapar o texto antes de inserir no HTML (html.escape).
2. Manter o comentário como dado, nunca como marcação.

Este arquivo é a referência de correção para a skill vulnerability-analysis.
"""

from __future__ import annotations

import html

ESCAPE_QUOTES = True


def save_comment(store: list[str], text: str) -> list[str]:
    """Armazena o comentário como dado (o escape acontece na renderização)."""
    store.append(text)
    return store


def render_page(comments: list[str]) -> str:
    """Renderização corrigida: o texto é escapado antes de virar HTML."""
    items = "".join(
        f"<li>{html.escape(comment, quote=ESCAPE_QUOTES)}</li>"
        for comment in comments
    )
    return f"<html><body><ul>{items}</ul></body></html>"


if __name__ == "__main__":
    comments = save_comment([], "comentário normal")
    comments = save_comment(comments, "<script>alert('xss')</script>")
    print("HTML gerado (corrigido):")
    print(render_page(comments))
