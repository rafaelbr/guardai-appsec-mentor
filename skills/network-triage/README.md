# Skill: network-triage

Triagem assistida de relatórios do `net-triage-ai` (repositório irmão deste
desafio): a IA analisa o `report.json`, cita IDs de evidência, separa o que o PCAP prova
do que é hipótese, declara o que está cifrado e **pergunta ao analista o que
só ele pode responder** antes de concluir.

## Por que existe

Um LLM lendo PCAP cru alucina; o net-triage-ai existe para dar ao modelo um
relatório factual e auditável (cada fato com um ID `E###`, cada achado de
regra com um ID `A###`). Esta skill fecha a corrente do outro lado: ela obriga
a análise a citar apenas IDs existentes, a marcar inferências como inferências
e a deixar a decisão final com o humano.

## Como a corrente funciona

```text
captura (tshark) ─► net-triage-ai ─► report.json (E###/A###)
                                          │
                                          ▼
              esta skill (network-triage) ─► observado × inferido
                                          │
                                          ▼
                              perguntas ao analista ─► veredito humano
```

## O que a skill faz de diferente

- **Fato só com ID.** "Fluxo para `X:2525` (E009)" é dito; "foi o vírus" não é — atribuição de processo exige Sysmon/ETW.
- **Hipótese com contraponto.** Cada padrão (beacon, SMTP, porta incomum) vem com a explicação benigna possível.
- **Cifrado é declarado.** STARTTLS esconde o conteúdo; a skill declara em vez de especular.
- **Pergunta bloqueante.** "Você reconhece este envio às HH:MM?" vem antes da conclusão, não depois.

## Uso

Leve o `report.json` (ou `prompt.md` do net-triage-ai) ao agente e diga algo
como: "Analise este relatório com a skill network-triage". O processo, o
formato de saída e o exemplo real (laboratório de 2026-12-11) estão no
[`SKILL.md`](SKILL.md).

Esta skill também acompanha o próprio `net-triage-ai`
(`skills/network-triage/SKILL.md`), voltada a quem usa só o coletor: lá ela
instrui como obter o relatório e traz o `AGENTS.md` para o harness carregar
automaticamente. As duas cópias devem permanecer em sincronia.

## Evidência

Os relatórios reais usados no exemplo da skill estão em
`../net-triage-ai/docs/evidence/` (repositório `net-triage-ai`): coletor SMTP
local em claro (anexo extraído com SHA-256 igual ao original) e envio real ao
Mailtrap com STARTTLS (metadados apenas, conteúdo cifrado declarado).
