"""
Laboratório de IDOR (intencionalmente vulnerável).

AVISO:
- Use somente em ambiente local/isolado.
- Não há verificação de dono do documento, de propósito.
- Não reutilize este código em produção.

Objetivo didático: mostrar como buscar um registro só pelo id, sem conferir se
ele pertence ao usuário logado, permite acesso a dados de outra pessoa
(Insecure Direct Object Reference).
"""

from __future__ import annotations

DOCUMENTS: dict[int, dict[str, str]] = {
    1: {"id": "1", "owner": "alice", "title": "Notas da Alice", "content": "rascunho privado"},
    2: {"id": "2", "owner": "bob", "title": "Notas do Bob", "content": "orçamento pessoal"},
}


def get_document(
    doc_id: int,
    current_user: str,
    store: dict[int, dict[str, str]] | None = None,
) -> dict[str, str] | None:
    """
    Busca VULNERÁVEL DE PROPÓSITO.

    Recebe o usuário logado, mas não o usa: qualquer id devolve o documento,
    inclusive de outro dono.
    """
    data = DOCUMENTS if store is None else store
    return data.get(doc_id)


if __name__ == "__main__":
    print("Alice lê o doc 1 (dela):", get_document(1, "alice"))
    print("Bob lê o doc 1 (da Alice):", get_document(1, "bob"))
