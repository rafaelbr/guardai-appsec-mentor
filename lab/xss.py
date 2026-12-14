"""
Laboratório de XSS armazenado (intencionalmente vulnerável).

AVISO:
- Use somente em ambiente local/isolado.
- O HTML é montado por concatenação, sem escape, de propósito.
- Não reutilize este código em produção.

Objetivo didático: mostrar como um comentário salvo sem escape vira script
executado no navegador de quem lê a página (XSS armazenado).
"""

from __future__ import annotations


def save_comment(store: list[str], text: str) -> list[str]:
    """Armazena o comentário exatamente como veio (sem sanitizar)."""
    store.append(text)
    return store


def render_page(comments: list[str]) -> str:
    """
    Renderiza VULNERÁVEL DE PROPÓSITO.

    Cada comentário é inserido no HTML sem escape. Um valor como
    "<script>alert(1)</script>" vira código executável na página.
    """
    items = "".join(f"<li>{comment}</li>" for comment in comments)
    return f"<html><body><ul>{items}</ul></body></html>"


if __name__ == "__main__":
    comments = save_comment([], "comentário normal")
    comments = save_comment(comments, "<script>alert('xss')</script>")
    print("HTML gerado (vulnerável):")
    print(render_page(comments))
