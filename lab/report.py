"""
Saída estruturada do GuardAI.

Define o formato de um achado (finding) e valida um relatório JSON contra ele,
para permitir uso em CI, comparação entre análises e revisão por outra pessoa.

Sem dependências externas: a validação é feita em Python puro, espelhando
`finding_schema.json`.

Uso:

    python -m lab.report lab/example_finding.json
    python lab/report.py lab/example_finding.json   # da pasta lab
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REQUIRED_FIELDS = (
    "id",
    "title",
    "cwe",
    "owasp",
    "severity",
    "impact",
    "probability",
    "evidence",
    "fix",
    "validation",
)
OPTIONAL_FIELDS = ("mitre", "cvss", "status")
ALLOWED_FIELDS = set(REQUIRED_FIELDS) | set(OPTIONAL_FIELDS)
SEVERITIES = {"critical", "high", "medium", "low", "info"}
PROBABILITIES = {"high", "medium", "low"}
STATUSES = {"open", "fixed", "accepted"}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _is_str_list(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) >= 1
        and all(_is_non_empty_str(item) for item in value)
    )


def validate_finding(finding: object) -> list[str]:
    """Valida um achado e retorna a lista de erros (vazia se estiver ok)."""
    errors: list[str] = []

    if not isinstance(finding, dict):
        return ["o achado precisa ser um objeto JSON"]

    for field in REQUIRED_FIELDS:
        if field not in finding:
            errors.append(f"campo obrigatório ausente: {field}")

    for field in finding:
        if field not in ALLOWED_FIELDS:
            errors.append(f"campo desconhecido: {field}")

    for field in ("id", "title", "owasp", "impact", "fix"):
        if field in finding and not _is_non_empty_str(finding[field]):
            errors.append(f"{field} precisa ser texto não vazio")

    cwe = finding.get("cwe")
    if cwe is not None and (not _is_non_empty_str(cwe) or not cwe.startswith("CWE-")):
        errors.append("cwe precisa seguir o formato CWE-<número>")

    severity = finding.get("severity")
    if severity is not None and severity not in SEVERITIES:
        errors.append(f"severity inválida: {severity!r} (use {sorted(SEVERITIES)})")

    probability = finding.get("probability")
    if probability is not None and probability not in PROBABILITIES:
        errors.append(f"probability inválida: {probability!r} (use {sorted(PROBABILITIES)})")

    cvss = finding.get("cvss")
    if cvss is not None and not (isinstance(cvss, (int, float)) and 0 <= cvss <= 10):
        errors.append("cvss precisa ser um número entre 0 e 10")

    if "evidence" in finding and not _is_str_list(finding["evidence"]):
        errors.append("evidence precisa ser uma lista com pelo menos um texto")

    if "validation" in finding and not _is_str_list(finding["validation"]):
        errors.append("validation precisa ser uma lista com pelo menos um texto")

    status = finding.get("status")
    if status is not None and status not in STATUSES:
        errors.append(f"status inválido: {status!r} (use {sorted(STATUSES)})")

    if "mitre" in finding and not _is_non_empty_str(finding.get("mitre")):
        errors.append("mitre, quando presente, precisa ser texto não vazio")

    return errors


def render_markdown(finding: dict) -> str:
    """Renderiza o achado em Markdown, no formato da skill."""
    lines = [
        f"## {finding.get('id', 'FINDING')} — {finding.get('title', '')}",
        "",
        f"- **Classificação:** {finding.get('cwe', '')} · {finding.get('owasp', '')}"
        + (f" · MITRE {finding.get('mitre')}" if finding.get("mitre") else ""),
        f"- **Severidade:** {finding.get('severity', '')}"
        + (f" (CVSS ~{finding.get('cvss')})" if finding.get("cvss") is not None else ""),
        f"- **Probabilidade:** {finding.get('probability', '')}",
        f"- **Status:** {finding.get('status', 'open')}",
        "",
        "### Impacto",
        finding.get("impact", ""),
        "",
        "### Evidências",
    ]
    lines += [f"- {item}" for item in finding.get("evidence", [])]
    lines += ["", "### Correção", finding.get("fix", ""), "", "### Validação"]
    lines += [f"- {item}" for item in finding.get("validation", [])]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("uso: python -m lab.report <arquivo.json> [--markdown]", file=sys.stderr)
        return 2

    path = Path(args[0])
    if not path.is_file():
        print(f"[!] Arquivo não encontrado: {path}", file=sys.stderr)
        return 2

    finding = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_finding(finding)
    if errors:
        print(f"[!] Relatório inválido ({len(errors)} problema(s)):")
        for error in errors:
            print(f"    - {error}")
        return 1

    print(f"[OK] {path} é um achado válido.")
    if "--markdown" in args:
        print()
        print(render_markdown(finding))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
