"""Testes dos laboratórios de XSS, IDOR e command injection.

Execute de dentro da pasta lab:

    python -m unittest -v test_scenarios

Ou da raiz do projeto:

    python -m unittest -v lab.test_scenarios

Cada teste mostra o comportamento na versão vulnerável e na corrigida.
"""

from __future__ import annotations

import os
import unittest

try:
    from . import (
        cmdinject,
        cmdinject_fixed,
        idor,
        idor_fixed,
        xss,
        xss_fixed,
    )
except ImportError:  # execução direta: python lab/test_scenarios.py
    import cmdinject  # type: ignore
    import cmdinject_fixed  # type: ignore
    import idor  # type: ignore
    import idor_fixed  # type: ignore
    import xss  # type: ignore
    import xss_fixed  # type: ignore


class XssTests(unittest.TestCase):
    def test_vulnerable_renders_script(self) -> None:
        """O comentário malicioso vira marcação executável."""
        comments = xss.save_comment([], "<script>alert(1)</script>")
        rendered = xss.render_page(comments)
        self.assertIn("<script>alert(1)</script>", rendered)

    def test_fixed_escapes_script(self) -> None:
        """Na versão corrigida o script aparece como texto, não como tag."""
        comments = xss_fixed.save_comment([], "<script>alert(1)</script>")
        rendered = xss_fixed.render_page(comments)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)


class IdorTests(unittest.TestCase):
    def test_vulnerable_leaks_other_user_document(self) -> None:
        """Bob consegue ler o documento da Alice."""
        document = idor.get_document(1, "bob")
        self.assertIsNotNone(document)
        self.assertEqual(document["owner"], "alice")

    def test_fixed_denies_other_user_document(self) -> None:
        """A versão corrigida nega acesso a documento de outro dono."""
        self.assertIsNone(idor_fixed.get_document(1, "bob"))

    def test_fixed_allows_owner(self) -> None:
        """O dono continua acessando o próprio documento."""
        document = idor_fixed.get_document(1, "alice")
        self.assertIsNotNone(document)
        self.assertEqual(document["owner"], "alice")


class CommandInjectionTests(unittest.TestCase):
    @staticmethod
    def _payload() -> str:
        separator = "&" if os.name == "nt" else ";"
        return f"127.0.0.1 {separator} echo INJETADO"

    def test_vulnerable_executes_injected_command(self) -> None:
        """O comando extra injetado roda na versão vulnerável."""
        result = cmdinject.check_host(self._payload())
        self.assertIn("INJETADO", result.stdout)

    def test_fixed_rejects_injected_input(self) -> None:
        """A versão corrigida rejeita a entrada maliciosa."""
        self.assertFalse(cmdinject_fixed.is_valid_host(self._payload()))
        self.assertIsNone(cmdinject_fixed.check_host(self._payload()))

    def test_fixed_keeps_payload_as_single_argument(self) -> None:
        """Sem shell, o payload inteiro vira um único argumento (texto)."""
        command = cmdinject_fixed.build_command(self._payload())
        self.assertEqual(command[-1], self._payload())
        self.assertNotIn("shell", command)


if __name__ == "__main__":
    unittest.main(verbosity=2)
