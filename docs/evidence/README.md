# Evidências — GuardAI

Esta pasta guarda a evidência da demo. O passo a passo para reproduzir está em [`../runbook.md`](../runbook.md).

| Arquivo | O que mostra |
|---|---|
| [`transcript.md`](transcript.md) | Transcrição completa da demo: prompt, gates, análise, correção e validação |
| [`lab-tests.txt`](lab-tests.txt) | Saída real dos 28 testes, da guarda de prompt injection e da validação do achado JSON |
| [`harness-appsec-sessao.md`](harness-appsec-sessao.md) | Sessão do harness reproduzida nos prints: o agente parando no gate antes de analisar |
| [`comparacao-com-e-sem-habilidade.md`](comparacao-com-e-sem-habilidade.md) | Mesmo modelo e mesmo prompt, com e sem a habilidade: o efeito do método |
| [`transcript-ubuntu-exposto.md`](transcript-ubuntu-exposto.md) | Alvo exposto na internet: o agente pede autorização e escopo antes de qualquer comando |
| [`img/`](img/README.md) | Prints do harness (pergunta, análise, validação) |

A evidência é textual. O `lab-tests.txt` pode ser reproduzido a qualquer momento com `python -m unittest discover -s lab -p "test_*.py" -v`.

## Conteúdo da transcrição

- prompt enviado;
- perguntas de autorização e contexto;
- respostas do contexto;
- análise completa do agente;
- saída real dos testes da demo (8, na ocasião); a suíte atual (28) está em [`lab-tests.txt`](lab-tests.txt);
- o que funcionou, limitações e ajustes na skill.
