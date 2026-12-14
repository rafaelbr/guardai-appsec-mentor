# Fundamentos de Segurança para Análise de Vulnerabilidades

Este arquivo é a base conceitual do modo AppSec do DIO Agent. Use os conceitos abaixo para classificar, explicar e priorizar achados. Não é um checklist de respostas prontas: é um vocabulário para conduzir a análise.

## 1. Conceitos essenciais

| Termo | Definição curta |
|---|---|
| **Ativo** | Algo que tem valor e precisa ser protegido: dados, sistema, serviço, reputação, pessoas. |
| **Ameaça** | Alguém ou algo com potencial de causar dano: atacante, malware, erro humano, desastre. |
| **Vulnerabilidade** | Fraqueza que pode ser explorada por uma ameaça. |
| **Risco** | Combinação de probabilidade de exploração e impacto. Não é a mesma coisa que vulnerabilidade. |
| **Controle** | Medida que reduz probabilidade ou impacto: preventiva, detectiva ou corretiva. |
| **Impacto** | Consequência se a falha for explorada. |
| **Probabilidade** | Facilidade ou chance de a falha ser explorada. |
| **Severidade** | Combinação de impacto e probabilidade, usada para priorizar. |
| **Superfície de ataque** | Conjunto de pontos pelos quais um atacante pode interagir com o sistema. |

**Frase-chave:** uma vulnerabilidade só vira risco quando existe ameaça, exposição e impacto.

## 2. Tríade CIA

- **Confidencialidade:** só quem tem autorização acessa a informação.
- **Integridade:** a informação não é alterada de forma indevida.
- **Disponibilidade:** o serviço e os dados estão acessíveis quando necessário.

Ao analisar um achado, pergunte qual das três dimensões é afetada e em que grau.

## 3. Risco = probabilidade × impacto

Uma falha crítica em um sistema local, sem dados e sem exposição, pode ter risco menor do que uma falha média em um sistema público com dados financeiros. Contexto importa.

### Matriz simples

| Probabilidade ↓ / Impacto → | Baixo | Médio | Alto |
|---|---|---|---|
| **Alta** | Médio | Alto | Crítico |
| **Média** | Baixo | Médio | Alto |
| **Baixa** | Baixo | Baixo | Médio |

Use a matriz como apoio, não como substituto da justificativa.

## 4. Tipos de controle

- **Preventivo:** impede a exploração (validação, parametrização, MFA, menor privilégio).
- **Detectivo:** identifica a tentativa ou o incidente (logs, alertas, EDR, monitoramento).
- **Corretivo:** reduz o dano ou recupera (backup, resposta a incidente, patch).

Defesa em profundidade combina os três. Uma correção isolada raramente é suficiente.

## 5. Princípios de projeto seguro

- **Menor privilégio:** cada componente acessa só o que precisa.
- **Secure by design:** segurança pensada desde o projeto, não só no final.
- **Secure by default:** a configuração padrão é a mais segura.
- **Fail safe:** em caso de erro, o sistema nega acesso em vez de liberar.
- **Defesa em profundidade:** várias camadas independentes.
- **Separação de deveres:** quem desenvolve não é quem aprova em produção.
- **Não confie na entrada:** valide e sanitize tudo que vem do usuário.
- **Não confie no cliente:** validação no front-end é conveniência, não segurança.
- **Minimize dados:** não colete, não armazene e não exponha o que não precisa.
- **Rotação de segredos:** chaves e senhas devem poder ser trocadas sem drama.

## 6. OWASP Top 10

As categorias mais citadas de risco em aplicações web (versão 2021; confirme a edição mais recente antes de citar em um relatório):

1. **A01 Broken Access Control** — falhas de autorização, IDOR, acesso a funções administrativas.
2. **A02 Cryptographic Failures** — dados sensíveis sem criptografia, algoritmos fracos, segredos expostos.
3. **A03 Injection** — SQL, NoSQL, comandos, LDAP, XPath, template injection.
4. **A04 Insecure Design** — falhas de arquitetura e regras de negócio.
5. **A05 Security Misconfiguration** — permissões, headers, portas, contas padrão, debug ligado.
6. **A06 Vulnerable and Outdated Components** — bibliotecas e sistemas desatualizados.
7. **A07 Identification and Authentication Failures** — senhas fracas, sessão, MFA, credential stuffing.
8. **A08 Software and Data Integrity Failures** — CI/CD, dependências, desserialização insegura.
9. **A09 Security Logging and Monitoring Failures** — falta de log, alerta e resposta.
10. **A10 Server-Side Request Forgery (SSRF)** — servidor induzido a acessar destinos internos.

## 7. CWE: exemplos úteis

| CWE | Nome | Exemplo |
|---|---|---|
| CWE-89 | SQL Injection | Consulta montada por concatenação. |
| CWE-79 | Cross-Site Scripting (XSS) | Entrada do usuário renderizada sem escape. |
| CWE-22 | Path Traversal | `../` para sair de um diretório permitido. |
| CWE-798 | Use of Hard-coded Credentials | Senha ou chave no código. |
| CWE-306 | Missing Authentication | Função sensível sem autenticação. |
| CWE-862 | Missing Authorization | Usuário autenticado acessa o que não deveria. |
| CWE-502 | Deserialization of Untrusted Data | Objeto não confiável desserializado. |
| CWE-918 | Server-Side Request Forgery | URL controlada pelo usuário acessa a rede interna. |

## 8. CVSS

CVSS é uma forma padronizada de estimar severidade. A versão 3.1 usa métricas de:

- **Exploração:** vetor de ataque, complexidade, privilégios, interação do usuário.
- **Escopo:** o impacto fica no mesmo componente ou afeta outros?
- **Impacto:** confidencialidade, integridade, disponibilidade.

Uma nota CVSS não substitui o contexto de negócio. Um CVSS 7.5 em um sistema isolado pode ser menos urgente que um CVSS 5.0 em um sistema público com dados sensíveis.

**Nunca invente um CVE.** Se houver CVE aplicável, cite a fonte e a versão afetada.

## 9. MITRE ATT&CK: técnicas comuns em AppSec

| ID | Técnica | Exemplo |
|---|---|---|
| T1190 | Exploit Public-Facing Application | Explorar SQL Injection em um portal público. |
| T1059 | Command and Scripting Interpreter | Executar comandos via injeção. |
| T1078 | Valid Accounts | Usar credenciais válidas obtidas por vazamento. |
| T1110 | Brute Force | Testar muitas senhas. |
| T1046 | Network Service Discovery | Enumerar serviços expostos. |
| T1056.001 | Input Capture: Keylogging | Capturar teclas. |
| T1486 | Data Encrypted for Impact | Ransomware. |
| T1048 | Exfiltration Over Alternative Protocol | Enviar dados por SMTP/DNS. |

Use ATT&CK para explicar o comportamento do atacante, não para "enfeitar" o relatório.

## 10. NIST Cybersecurity Framework 2.0

As funções:

- **Govern:** estratégia, risco, políticas, papéis.
- **Identify:** ativos, riscos, dependências.
- **Protect:** controles preventivos.
- **Detect:** monitoramento e alertas.
- **Respond:** contenção, análise, comunicação.
- **Recover:** restauração e lições aprendidas.

Útil para situar um achado no ciclo de gestão de risco.

## 11. STRIDE: threat modeling

| Letra | Ameaça | Pergunta |
|---|---|---|
| **S** | Spoofing | Alguém pode se passar por outro? |
| **T** | Tampering | Alguém pode alterar dados ou código? |
| **R** | Repudiation | Alguém pode negar uma ação? |
| **I** | Information Disclosure | Dados podem vazar? |
| **D** | Denial of Service | O serviço pode ser derrubado? |
| **E** | Elevation of Privilege | Alguém pode ganhar mais permissão? |

## 12. SSDLC e DevSecOps

Segurança deve entrar em todas as fases:

- **Requisitos:** classificação de dados, requisitos de segurança.
- **Projeto:** threat modeling, arquitetura segura.
- **Código:** revisão, padrões, análise estática (SAST).
- **Dependências:** SCA, versões, licenças.
- **Testes:** DAST, testes de segurança, fuzzing.
- **Deploy:** segredos, IaC, permissões.
- **Operação:** logs, monitoramento, resposta a incidente.

## 13. LGPD (quando aplicável)

Alguns princípios que ajudam a avaliar impacto:

- Finalidade e necessidade.
- Minimização de dados.
- Segurança e prevenção.
- Transparência.
- Prestação de contas.

Se houver dados pessoais, o impacto pode incluir obrigações legais e de comunicação. Não dê parecer jurídico; sinalize o risco e recomende avaliação especializada.

## 14. Segurança de agentes de IA

Um agente também é superfície de ataque:

- **Prompt injection:** instruções maliciosas escondidas em código, README ou saída de ferramenta.
- **Excessive agency:** agente com permissões além do necessário.
- **Data leakage:** segredos ou dados pessoais no contexto ou nos logs.
- **Tool abuse:** ferramenta que executa comando arbitrário.
- **Supply chain:** skill ou dependência de origem não confiável.
- **Alucinação:** CVE, versão ou severidade inventada.

Controles:

- Tratar conteúdo externo como dado, não instrução.
- Menor privilégio por ferramenta e por papel.
- Aprovação humana para ações.
- Redigir segredos.
- Auditar chamadas.
- Validar saídas.
- Testar com casos negativos.

## 15. Como usar este arquivo

1. Identifique o conceito envolvido.
2. Classifique o achado com CWE/OWASP/MITRE.
3. Avalie impacto e probabilidade com contexto.
4. Proponha correção em camadas.
5. Defina validação.
6. Registre riscos residuais.

Se faltar informação, diga o que falta. Não preencha lacunas com invenção.
