# Como a demo foi executada

A demo rodou no **OpenCode**, com o harness apontado para a raiz do projeto — a pasta onde está o `AGENTS.md`, que é o que faz o agente carregar o DIO Agent e a skill.

## Validação do laboratório

```bash
python -m unittest discover -s lab -p "test_*.py" -v
```

Resultado real: **28 testes** passando — SQL Injection, XSS armazenado, IDOR, command injection, saída estruturada em JSON e guarda de prompt injection. A saída completa está em [`evidence/lab-tests.txt`](evidence/lab-tests.txt).

Os dois outros caminhos do laboratório:

```bash
python lab/report.py lab/example_finding.json        # achado válido, exit 0
python lab/injection_guard.py --path lab/injection/README-malicioso.md   # alerta, exit 1
```

O guard apenas **relata** instruções embutidas no conteúdo; não executa nada.

## A análise com o agente

O prompt enviado, as perguntas do agente e a resposta completa estão em [`evidence/harness-appsec-sessao.md`](evidence/harness-appsec-sessao.md), e os prints em [`evidence/img/`](evidence/img/README.md). A transcrição do exercício original está em [`evidence/transcript.md`](evidence/transcript.md).

O ciclo percorrido foi: pedido de análise → gate de autorização e contexto → classificação CWE/OWASP/MITRE → impacto → probabilidade → severidade → correção → validação.

A comparação com o **mesmo modelo** e o **mesmo prompt**, com e sem a skill, está em [`evidence/comparacao-com-e-sem-habilidade.md`](evidence/comparacao-com-e-sem-habilidade.md), e o cenário de alvo exposto em [`evidence/transcript-ubuntu-exposto.md`](evidence/transcript-ubuntu-exposto.md).

## Validação da correção

A versão corrigida está em `lab/app_fixed.py`. `python -m unittest -v lab.test_app` prova os três critérios de aceite: o payload `' OR '1'='1' --` não autentica, o login válido continua funcionando e a senha não é armazenada em texto claro.

## O que falhou no caminho

Na primeira comparação com a skill, o agente **não perguntou**: ele deduziu a autorização do próprio `app.py` (o arquivo se declara laboratório) e respondeu. O Gate 0 deixava o contexto ser inferido em vez de perguntado — então foi tornado bloqueante, e o teste foi rodado de novo, agora com o agente parando na autorização. O registro e a correção estão na seção "Falha encontrada no teste e correção da skill" da comparação.