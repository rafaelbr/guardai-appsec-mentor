# Notas do laboratório — GuardAI

Diário de bordo: o que eu tentei, o que deu errado, como resolvi e o que ainda não sei.

## Por que o GuardAI existe

A base é o DIO Agent, um mentor de aprendizado. Eu queria que ele soubesse conduzir uma análise de segurança como um profissional: confirmar autorização, perguntar o contexto, medir risco, corrigir e validar. Então escrevi a skill `vulnerability-analysis` com gates e um formato de saída fixo.

## O que deu errado (e o que mudou)

- **Harness.** A demo saiu no OpenCode, não no Hermes, porque o OpenCode lê o `AGENTS.md` direto. Registrei isso no README e no runbook para não dar a entender que o agente depende de um harness específico.
- **Os gates no README.** A skill tem 10 gates, mas o README listava 9 — eu tinha esquecido o "registro". Percebi numa revisão e corrigi.
- **Transcrição.** No começo eu queria uma transcrição "bonita". Depois entendi que o valor está no processo real, inclusive nos erros. Deixei a conversa como saiu e passei a chamar o arquivo de evidência.
- **Testes.** Comecei com 8 (SQL Injection). Depois adicionei XSS armazenado, IDOR e command injection, mais uma guarda de prompt injection e um validador de achado em JSON. Hoje são 28.

## O que ainda quero fazer

- Testar a skill contra um alvo real, com autorização — por enquanto é só laboratório.

## O que eu ainda não sei

- Se a saída estruturada em JSON aguenta um projeto grande de verdade, com muitos achados.
