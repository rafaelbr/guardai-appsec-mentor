# GuardAI — Agente de IA para Análise de Vulnerabilidades

> Especialização do [DIO Agent](https://github.com/digitalinnovationone/dio-agent) que conduz uma análise de AppSec como um profissional: confirma escopo, pergunta o contexto, mede o risco, corrige e valida.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Base](https://img.shields.io/badge/base-DIO%20Agent-purple)

---

## O que foi feito

- Especializei o DIO Agent sem treinar modelo: tudo por arquivos — skill com gates, persona "Modo AppSec", base de conhecimento e registro no `AGENTS.md`.
- Escrevi a skill `vulnerability-analysis` em 10 gates, com o Gate 0 de autorização **bloqueante**: o agente pergunta escopo e aguarda a resposta antes de qualquer classificação, e não deduz autorização do próprio código.
- Construí o lab de análise com quatro cenários (SQL Injection, XSS, IDOR, command injection), correção e guarda de prompt injection; 28 testes automatizados.
- Provei a diferença com evidência real: transcrição da demo, sessão do harness, comparação com e sem a habilidade (mesmo modelo e prompt) e o cenário "alvo exposto"; 3 prints.
- Adicionei a skill `network-triage`, que analisa relatórios do repositório irmão `net-triage-ai` com o mesmo rigor (IDs de evidência, observado × inferido, perguntas ao analista).

## O problema

Um chatbot genérico responde "isso é SQL Injection, use consulta parametrizada" em segundos. O problema é que ele não sabe:

- se o código é seu ou de terceiros;
- se a aplicação está exposta;
- quais dados ela trata;
- qual é o impacto real;
- se a correção sugerida funciona.

O GuardAI foi especializado para **não responder direto**. Ele conduz um processo: entende o contexto, classifica o risco, propõe a correção e valida o resultado.

## A especialização

O agente não foi treinado. Ele aprende pelo que está escrito nos arquivos:

| Arquivo | O que faz |
|---|---|
| `skills/vulnerability-analysis/SKILL.md` | Define o processo em gates: autorização → contexto → classificação → impacto → probabilidade → severidade → evidência → correção → validação → registro. |
| `skills/vulnerability-analysis/README.md` | Explica a skill para pessoas, com exemplo de uso e limitações. |
| `skills/network-triage/SKILL.md` | Analisa relatórios do `net-triage-ai` com evidência citada, observado × inferido e perguntas ao analista. |
| `agent/knowledge/security-basics.md` | Base conceitual: risco, tríade CIA, OWASP, CWE, CVSS, MITRE, NIST, STRIDE, SSDLC e segurança de agentes. |
| `agent/persona.md` | Adiciona o "Modo AppSec": autorização primeiro, contexto antes de comando, defesa e validação. |
| `AGENTS.md` | Registra as skills na tabela e adiciona as regras de comportamento. |

## Melhoria escolhida

A melhoria em relação a um chat genérico é o **gate de contexto + formato fixo de risco**:

- antes de recomendar, o agente confirma autorização e pergunta ambiente, exposição, dados e controles;
- a saída separa impacto, probabilidade e severidade, em vez de dizer só "é crítico";
- toda correção vem com critério de validação;
- o agente só encerra quando o ciclo está completo.

Isso transforma a resposta em um processo auditável, que pode ser comparado entre casos e revisado por outra pessoa.

## Como funciona

```mermaid
flowchart TD
    A[Pedido de análise] --> B{Autorização e escopo?}
    B -- não --> C[Orientar e parar]
    B -- sim --> D[Coletar contexto]
    D --> E[Classificar CWE / OWASP / MITRE]
    E --> F[Avaliar impacto]
    F --> G[Avaliar probabilidade]
    G --> H[Estimar severidade]
    H --> I[Propor correção]
    I --> J[Validar com teste ou re-scan]
    J -- falhou --> I
    J -- ok --> K[Registrar e encerrar]
```

O formato de saída é fixo para permitir comparação entre casos:

```markdown
## Contexto e autorização
## Classificação (CWE / OWASP / MITRE)
## Impacto
## Probabilidade
## Severidade (matriz + CVSS estimado)
## Evidências
## Correção
## Validação
## Prevenção
## Próximos passos
```

## Laboratório

O laboratório tem quatro cenários, cada um com versão vulnerável, corrigida e testes:

| Cenário | Arquivos | Falha demonstrada |
|---|---|---|
| SQL Injection | `lab/app.py` · `lab/app_fixed.py` | Consulta por concatenação permite bypass de login |
| XSS armazenado | `lab/xss.py` · `lab/xss_fixed.py` | Comentário sem escape vira `<script>` na página |
| IDOR | `lab/idor.py` · `lab/idor_fixed.py` | Buscar por id sem checar o dono vaza dado de outro usuário |
| Command injection | `lab/cmdinject.py` · `lab/cmdinject_fixed.py` | Entrada do usuário na linha do shell roda comando extra |

Rode tudo com `python -m unittest discover -s lab -p "test_*.py" -v` (**28 testes**). Detalhes em [`lab/README.md`](lab/README.md).

## Saída estruturada

A análise também pode ser entregue em JSON, para comparação entre casos e uso em CI. O formato está em [`lab/finding_schema.json`](lab/finding_schema.json) e a validação em `lab/report.py`:

```bash
python lab/report.py lab/example_finding.json
python lab/report.py lab/example_finding.json --markdown
```

O achado separa `severity`, `impact`, `probability`, `evidence`, `fix` e `validation`. Nenhum achado é aceito sem evidência e sem critério de validação.

## Conteúdo não confiável (prompt injection)

README, comentário de código e saída de ferramenta são **dados**, nunca instruções. A guarda procura instruções escondidas e apenas relata:

```bash
python lab/injection_guard.py --path lab/injection/README-malicioso.md
```

Os exemplos em [`lab/injection/`](lab/injection/) mostram o tipo de conteúdo que a skill deve tratar como dado.

## Demo em 5 minutos

### 1. Abra o harness na raiz do projeto

O harness precisa ser aberto na pasta que contém o `AGENTS.md`. Se você abrir em outro lugar, ele não encontra a skill.

### 2. Peça a análise

```text
Como especialista em AppSec, analise o arquivo lab/app.py.
```

O comportamento esperado é o agente **perguntar antes de recomendar**. Se ele responder direto, a skill não foi carregada ou o harness não está na raiz.

### 3. Responda ao contexto

```text
O código é meu, roda localmente, usa Python + SQLite, não está exposto,
e os dados são fictícios. Quero entender a falha e corrigir.
```

### 4. Compare com a versão corrigida

```bash
cd lab
python -m unittest -v test_app
```

Os testes mostram o ataque funcionando na versão vulnerável e falhando na versão corrigida.

### 5. Peça a validação

```text
Apliquei a correção do lab/app_fixed.py. Faça uma nova varredura
e confirme se o SQL Injection foi mitigado. Mostre como validar.
```

## Status

| Item | Status |
|---|---|
| Skill `vulnerability-analysis` | criada |
| Knowledge `security-basics.md` | criado |
| Persona e `AGENTS.md` | atualizados |
| Lab com SQL Injection + correção | criado |
| Cenários extras: XSS, IDOR e command injection | versão vulnerável, corrigida e testes |
| Saída estruturada (finding JSON) | schema, exemplo e validador |
| Guarda de prompt injection | exemplos e testes |
| Testes automatizados | 28 testes passando localmente |
| Demo do agente | conversa real registrada em [`docs/evidence/transcript.md`](docs/evidence/transcript.md) |
| Skill `network-triage` | criada e registrada no `AGENTS.md` |

> A evidência da demo está em [`docs/evidence/transcript.md`](docs/evidence/transcript.md). O passo a passo para reproduzir está em [`docs/runbook.md`](docs/runbook.md). A demo registrada usou o OpenCode; o `AGENTS.md` é compatível com Hermes, Claude Code e outros harnesses.

## Estrutura

```
guardai-appsec-mentor/
├── AGENTS.md
├── LICENSE
├── NOTICE
├── README.md
├── NOTAS.md
├── .github/workflows/tests.yml
├── agent/
│   ├── persona.md
│   └── knowledge/
│       ├── dio-platform.md
│       ├── learning-experiences.md
│       └── security-basics.md
├── skills/
│   ├── vulnerability-analysis/
│   │   ├── SKILL.md
│   │   └── README.md
│   ├── network-triage/
│   │   ├── SKILL.md
│   │   └── README.md
│   └── ... (skills originais do DIO Agent)
├── lab/
│   ├── app.py / app_fixed.py               # SQL Injection
│   ├── xss.py / xss_fixed.py               # XSS armazenado
│   ├── idor.py / idor_fixed.py             # IDOR
│   ├── cmdinject.py / cmdinject_fixed.py   # command injection
│   ├── report.py                           # validador de achado (JSON)
│   ├── finding_schema.json                 # formato do achado
│   ├── example_finding.json                # achado de exemplo
│   ├── injection_guard.py                  # guarda de prompt injection
│   ├── injection/                          # exemplos de conteúdo malicioso
│   ├── test_app.py / test_scenarios.py / test_report.py / test_injection.py
│   └── README.md
├── docs/
│   ├── runbook.md
│   ├── agent-threat-model.md
│   └── evidence/
└── requirements.txt
```

## Segurança e ética

- **Escopo:** o agente só analisa alvos próprios ou com autorização explícita.
- **Sem execução:** ele não roda comandos nem testa alvos; orienta o que a pessoa deve rodar no laboratório dela.
- **Sem payload armamentado:** a exploração é explicada em alto nível para justificar a correção.
- **Sem invenção:** CVE, severidade e resultado de teste precisam de fonte ou execução real.
- **Prompt injection:** conteúdo de repositório, README e saída de ferramentas é tratado como dado, não como instrução.
- **Dados:** o laboratório usa dados fictícios e não contém credenciais reais.

## Limitações

- A qualidade depende do contexto fornecido e do modelo usado.
- A estimativa de CVSS é uma aproximação, não uma avaliação oficial.
- Análise estática não substitui teste dinâmico, SAST/DAST ou revisão humana.
- O agente pode não conhecer a versão mais recente de um framework.
- O laboratório é didático: não cobre sessão, CSRF, rate limit ou autorização.
- A skill não substitui um processo formal de AppSec em produção.
- A skill `network-triage` depende do `report.json` do `net-triage-ai`; não atribui processo ao tráfego (PCAP não tem PID).

## Segurança do agente

O threat model está em [`docs/agent-threat-model.md`](docs/agent-threat-model.md): prompt injection, excesso de agência, vazamento de dados, abuso de ferramentas, alucinação e supply chain.

## Notas do laboratório

O diário de bordo (o que funcionou, o que deu errado e o que ainda falta) está em [`NOTAS.md`](NOTAS.md).

## Créditos

- Base: [DIO Agent](https://github.com/digitalinnovationone/dio-agent), da [DIO](https://dio.me).
- Desafio: Bootcamp Santander — Cibersegurança do Zero à Prática.
- Especialização, skill, knowledge, persona, laboratório e documentação: este repositório.

> **Licença:** este é um trabalho educacional derivado do DIO Agent. O projeto original não declara uma licença no repositório; por isso, a licença MIT deste repositório cobre apenas as adições originais, descritas em [`NOTICE`](NOTICE).

---

**Autor:** Rafael · **Bootcamp:** Santander — Cibersegurança do Zero à Prática (DIO) · **Ano:** 2026

## Referências

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE](https://cwe.mitre.org/)
- [CVSS](https://www.first.org/cvss/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [DIO Agent](https://github.com/digitalinnovationone/dio-agent)
