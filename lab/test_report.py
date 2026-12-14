"""Testes da saída estruturada (finding JSON).

Execute de dentro da pasta lab:

    python -m unittest -v test_report

Ou da raiz do projeto:

    python -m unittest -v lab.test_report
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

try:
    from . import report
except ImportError:  # execução direta
    import report  # type: ignore

EXAMPLE = Path(__file__).with_name("example_finding.json")


def base_finding() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


class ValidateFindingTests(unittest.TestCase):
    def test_example_is_valid(self) -> None:
        self.assertEqual(report.validate_finding(base_finding()), [])

    def test_missing_required_field(self) -> None:
        finding = base_finding()
        del finding["fix"]
        errors = report.validate_finding(finding)
        self.assertTrue(any("fix" in error for error in errors))

    def test_invalid_severity(self) -> None:
        finding = base_finding()
        finding["severity"] = "gravíssima"
        errors = report.validate_finding(finding)
        self.assertTrue(any("severity" in error for error in errors))

    def test_empty_evidence(self) -> None:
        finding = base_finding()
        finding["evidence"] = []
        errors = report.validate_finding(finding)
        self.assertTrue(any("evidence" in error for error in errors))

    def test_cvss_out_of_range(self) -> None:
        finding = base_finding()
        finding["cvss"] = 42
        errors = report.validate_finding(finding)
        self.assertTrue(any("cvss" in error for error in errors))

    def test_unknown_field(self) -> None:
        finding = base_finding()
        finding["inventado"] = "x"
        errors = report.validate_finding(finding)
        self.assertTrue(any("desconhecido" in error for error in errors))

    def test_render_markdown_has_sections(self) -> None:
        markdown = report.render_markdown(base_finding())
        for section in ("Impacto", "Evidências", "Correção", "Validação"):
            self.assertIn(section, markdown)


if __name__ == "__main__":
    unittest.main(verbosity=2)
