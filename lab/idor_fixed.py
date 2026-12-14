"""
Versão corrigida do laboratório de IDOR.

Correções aplicadas:
1. Conferir se o documento pertence ao usuário logado antes de devolver.
2. Negar por padrão (retorna None) quando não há correspondência.

Este arquivo é a referência de correção para a skill vulnerability-analysis.
"""

from __future__ import annotations

try:
    from .idor import DOCUMENTS
except ImportError:  # execução direta
    from idor import DOCUMENTS  # type: ignore


def get_document(
    doc_id: int,
    current_user: str,
    store: dict[int, dict[str, str]] | None = None,
) -> dict[str, str] | None:
    """Busca corrigida: só devolve o documento se pertencer ao usuário."""
    data = DOCUMENTS if store is None else store
    document = data.get(doc_id)
    if document is None or document["owner"] != current_user:
        return None
    return document


if __name__ == "__main__":
    print("Alice lê o doc 1 (dela):", get_document(1, "alice"))
    print("Bob lê o doc 1 (da Alice):", get_document(1, "bob"))
