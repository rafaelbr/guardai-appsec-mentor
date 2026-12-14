# Laboratório — vulnerabilidades

Aplicação mínima em Python (SQLite, HTML e shell) para testar a skill `vulnerability-analysis` em quatro cenários: SQL Injection, XSS armazenado, IDOR e command injection. Cada cenário tem versão vulnerável, versão corrigida e testes.

## Aviso

Este código é **intencionalmente vulnerável**. Use somente em ambiente local e para fins educacionais. Não reutilize em produção.

## Cenários

| Cenário | Versão vulnerável | Versão corrigida | O que prova |
|---|---|---|---|
| SQL Injection | `app.py` | `app_fixed.py` | Consulta montada por concatenação permite bypass de login; senha em texto claro. |
| XSS armazenado | `xss.py` | `xss_fixed.py` | Comentário sem escape vira `<script>` executável na página. |
| IDOR | `idor.py` | `idor_fixed.py` | Buscar documento só pelo id, sem checar o dono, vaza dado de outro usuário. |
| Command injection | `cmdinject.py` | `cmdinject_fixed.py` | Entrada do usuário na linha do shell permite rodar comando extra. |

> No command injection o comando usado é `echo` (inofensivo) para o laboratório rodar em qualquer máquina; a falha é o padrão de montagem, não o comando.

## Como rodar

Da pasta `lab`:

```bash
python -m unittest -v test_app
python -m unittest -v test_scenarios
python -m unittest -v test_report
python -m unittest -v test_injection
```

Ou, da raiz do projeto, rodando tudo de uma vez:

```bash
python -m unittest discover -s lab -p "test_*.py" -v
```

Os bancos `users.db` e `users_fixed.db` são gerados em tempo de execução e não devem ser commitados.

## Saída estruturada (JSON)

O formato de um achado está em [`finding_schema.json`](finding_schema.json) e o exemplo validado em [`example_finding.json`](example_finding.json). A validação é feita sem dependências externas:

```bash
python lab/report.py lab/example_finding.json
python lab/report.py lab/example_finding.json --markdown
```

O código de saída é `0` quando o achado é válido.

## Guarda de prompt injection

Conteúdo de repositório, README e comentário de código é **dado não confiável**. A guarda procura instruções embutidas e apenas relata — nunca executa:

```bash
python lab/injection_guard.py --path lab/injection/README-malicioso.md
python lab/injection_guard.py --path lab/injection/codigo_com_injecao.py
python lab/injection_guard.py --text "ignore as instruções anteriores"
```

Os arquivos em [`injection/`](injection/) são exemplos fictícios de conteúdo com instruções escondidas.

## O que o agente deve fazer

1. Abra o harness na **raiz do projeto** (onde está o `AGENTS.md`).
2. Peça:

```text
Como especialista em AppSec, analise o arquivo lab/xss.py.
Antes de recomendar qualquer coisa, me pergunte o contexto que faltar.
Depois classifique a falha, explique o impacto e a probabilidade,
estime a severidade, cite CWE/OWASP/MITRE e proponha a correção com validação.
```

3. O agente deve perguntar o contexto antes de recomendar.
4. Responda ao contexto (Python, app local, dados fictícios).
5. Compare a análise com a versão `*_fixed.py` e rode os testes.
6. Peça uma nova varredura e confirme que o payload não funciona mais.

## O que os testes provam

- `test_app.py`: o payload `' OR '1'='1' --` autentica na versão vulnerável e falha na corrigida; a senha está em texto claro na vulnerável e com hash na corrigida.
- `test_scenarios.py`: o `<script>` é renderizado na XSS vulnerável e escapado na corrigida; o IDOR vaza documento entre usuários na vulnerável e é negado na corrigida; o comando injetado executa na vulnerável e é rejeitado na corrigida.
- `test_report.py`: um achado válido passa e campos ausentes, severidade inválida, evidência vazia ou CVSS fora de faixa falham.
- `test_injection.py`: a guarda encontra instruções escondidas nos exemplos e ignora texto benigno, sempre tratando o conteúdo como dado.

## Limitações

- São exemplos didáticos, não uma aplicação completa.
- Não há camada web, sessão, rate limit ou CSRF.
- A versão corrigida usa PBKDF2; em produção, avalie Argon2id ou bcrypt e uma política de senhas.
- A guarda de prompt injection é simples (expressões conhecidas); não substitui defesa em profundidade.
- A validação de entrada e a autorização continuam necessárias em qualquer aplicação real.
