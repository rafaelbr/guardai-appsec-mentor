# Transcrição — Demo GuardAI

- **Data da demo:** 2026-12-09
- **Harness:** OpenCode, com a pasta `guardai-appsec-mentor` como raiz
- **Arquivo analisado:** `lab/app.py`
- **Contexto:** laboratório próprio, local, dados fictícios

> **Formato da evidência:** transcrição em texto da conversa real.
>
> **Método:** a demo registra o processo completo da skill — contexto, classificação, correção e validação — com a resposta real do agente.

> Resposta real do agente, copiada da conversa. Ajustes: níveis dos títulos e formato do último passo, para refletir a evidência em texto.

## Prompt enviado

```text
Como especialista em AppSec, analise o arquivo lab/app.py.
Antes de recomendar qualquer coisa, me pergunte o contexto que faltar.
Depois classifique a falha, explique o impacto e a probabilidade,
estime a severidade, cite CWE/OWASP/MITRE e proponha a correção com validação.
```

## Perguntas do agente — gate de autorização e contexto

```text
Antes de analisar, preciso confirmar quatro pontos — é o gate de autorização e contexto da skill:

1. O lab/app.py é seu ou você tem autorização explícita para revisá-lo?
2. Ele roda onde: local, container, servidor ou cloud? Qual versão de Python e SQLite?
3. Está exposto à internet, a uma rede interna ou só localmente? Existe WAF, rate limit, MFA ou log de tentativas?
4. Que dados ele trata: fictícios, pessoais, credenciais ou financeiros?

Pode responder em uma frase por item. Com isso, eu classifico a falha, avalio impacto e probabilidade, estimo a severidade e proponho a correção com validação.
```

## Respostas de contexto

```text
1. É meu; é o laboratório do próprio repositório, então tenho autorização.
2. Roda localmente no Windows, com Python 3.14 e SQLite em arquivo local.
3. Não está exposto: só execução local, sem WAF, rate limit, MFA ou log de tentativas.
4. Os dados são fictícios (usuários admin, alice e bob), sem dados reais.
```

## Análise real do agente

### Contexto e autorização

- **Alvo:** `lab/app.py`, versão intencionalmente vulnerável do laboratório.
- **Autorização:** código próprio, revisão autorizada.
- **Escopo:** análise estática do arquivo e validação pelos testes locais. Nada foi testado contra serviço exposto.
- **Ambiente:** Windows, Python 3.14, SQLite em arquivo local.
- **Exposição:** apenas local.
- **Dados:** fictícios (`admin`, `alice`, `bob`).
- **Controles:** sem WAF, rate limit, MFA ou log de tentativas.
- **Objetivo:** entender a falha, classificar o risco e corrigir com validação.

### Classificação (CWE / OWASP / MITRE)

| Achado | Classificação |
|---|---|
| SQL Injection no login | **CWE-89** — Improper Neutralization of Special Elements used in an SQL Command |
|  | **OWASP Top 10 2021: A03** — Injection |
|  | **MITRE ATT&CK: T1190** — Exploit Public-Facing Application *(só se o login for exposto; no laboratório local, não se aplica diretamente)* |
| Senhas em texto claro | **CWE-256** — Plaintext Storage of a Password |
|  | **OWASP Top 10 2021: A02** — Cryptographic Failures |
|  | **MITRE ATT&CK: T1552.001** — Unsecured Credentials: Credentials In Files *(cenário de pós-exploração, se o banco for lido)* |

Não há CVE associado: é uma falha de código do próprio laboratório, não uma vulnerabilidade de produto específico.

### Impacto

**Em uma frase:** quem consegue chamar `login()` pode entrar como o primeiro usuário do banco — o `admin` — sem saber a senha; e quem lê o arquivo SQLite vê todas as senhas em texto claro.

**Tecnicamente:** a consulta é montada por concatenação:

```python
# lab/app.py, linhas 58-62
query = (
    "SELECT id, username FROM users "
    f"WHERE username = '{username}' AND password = '{password}'"
)
row = conn.execute(query).fetchone()
```

O payload `' OR '1'='1' --` fecha a string, transforma a condição em verdadeira e comenta o restante. Como o código usa `fetchone()`, ele retorna a primeira linha — o usuário `admin`. O teste `test_sql_injection_bypasses_login` confirma exatamente isso.

O impacto direto no laboratório é **bypass de autenticação**. Em uma aplicação real, isso poderia significar acesso a dados protegidos, ações administrativas e tomada de conta. As senhas em texto claro ampliam o problema: um vazamento do banco compromete todas as contas de uma vez, e os usuários podem reutilizar essas senhas em outros serviços.

| Dimensão | Avaliação |
|---|---|
| Confidencialidade | Alta em produção: credenciais e dados acessíveis |
| Integridade | Alta em produção: ações podem ser feitas como outro usuário |
| Disponibilidade | Baixa: a falha não derruba o serviço sozinha |
| Negócio / LGPD | Em produção, incidente com notificação e dano reputacional; no laboratório, sem dados reais |

### Probabilidade

- **No laboratório:** baixa. O código roda localmente, sem exposição, e os dados são fictícios.
- **Se for exposto por web/API:** alta. O payload é simples, conhecido, não exige autenticação e não há rate limit, WAF ou log para atrapalhar.
- **Nível de habilidade:** baixo. É uma técnica clássica de SQL Injection.
- **Senhas em texto claro:** a probabilidade depende do acesso ao arquivo `users.db`; localmente é baixa, mas backups, cópias e permissões frouxas aumentam a exposição.

### Severidade (matriz + CVSS estimado)

| Dimensão | Avaliação | Justificativa |
|---|---|---|
| Impacto | Alto em produção / Baixo no laboratório | Bypass de login e credenciais expostas; dados fictícios e ambiente local |
| Probabilidade | Baixa no laboratório / Alta se exposto | Sem exposição local; exploração trivial se houver acesso |
| Severidade contextual | **Média no laboratório** | Risco contido, mas a falha é grave por natureza |
| Severidade se exposto | **Alta a Crítica** | Bypass sem autenticação e potencial acesso administrativo |
| CVSS estimado | **9.1** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | Estimativa para o cenário exposto; não é um CVE |

> O CVSS é uma estimativa técnica para o cenário de exposição. No laboratório local, o score ambiental seria menor por causa do contexto. Não use essa nota como se fosse um CVE.

### Evidências

**1. Consulta concatenada — `lab/app.py:58-62`**

```python
query = (
    "SELECT id, username FROM users "
    f"WHERE username = '{username}' AND password = '{password}'"
)
row = conn.execute(query).fetchone()
```

**2. Senha em texto claro — `lab/app.py:32` e `36-43`**

```python
password TEXT NOT NULL
...
conn.executemany(
    "INSERT INTO users (username, password) VALUES (?, ?)",
    [
        ("admin", "admin123"),
        ("alice", "senha-forte"),
        ("bob", "bob123"),
    ],
)
```

**3. Testes que comprovam o comportamento — `lab/test_app.py:45-60`**

- `test_sql_injection_bypasses_login`: envia `' OR '1'='1' --` e espera `result["username"] == "admin"`.
- `test_password_is_stored_in_plaintext`: lê a coluna `password` e espera `"admin123"`.

**4. Resultado real da execução:** `Ran 8 tests ... OK`, incluindo os quatro testes da versão vulnerável e os quatro da versão corrigida.

### Correção

#### 1. Código — consulta parametrizada

Em vez de interpolar valores na string, use placeholders e passe os parâmetros separadamente. A versão corrigida já faz isso em `lab/app_fixed.py:81-82`:

```python
query = "SELECT id, username, salt, password_hash FROM users WHERE username = ?"
row = conn.execute(query, (username,)).fetchone()
```

O payload passa a ser tratado como **texto literal**, não como parte do SQL. A consulta parametrizada é a correção mais simples e a mais robusta para SQL Injection. ORMs também ajudam, mas não eliminam SQL bruto mal escrito.

#### 2. Código — hash de senha com salt

A versão corrigida usa PBKDF2-HMAC-SHA256 com salt por usuário e comparação em tempo constante (`lab/app_fixed.py:24-41`):

```python
ITERATIONS = 210_000

def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return salt.hex(), digest.hex()

def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(digest_hex)
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return hmac.compare_digest(actual, expected)
```

O banco passa a guardar `salt` e `password_hash`, nunca a senha. O login busca o usuário pelo nome e verifica o hash em Python — não dá para comparar o hash direto no SQL sem conhecer o salt.

**Trade-offs:** PBKDF2 é nativo do Python e simples de operar; Argon2id é mais resistente a GPU, mas adiciona dependência. 210.000 iterações é um ponto de partida; calibre conforme o hardware e o tempo de login aceitável.

#### 3. Configuração

- Restrinja a permissão do arquivo `users.db` ao usuário da aplicação.
- Não versione bancos, backups ou arquivos com credenciais.
- Não registre senhas em log.
- Se isso virar um serviço web: HTTPS, cookies seguros, rate limit, WAF e MFA.

#### 4. Arquitetura e processo

- Menor privilégio para o usuário do banco.
- SAST/DAST e revisão de código no fluxo de desenvolvimento.
- Testes de regressão para os payloads que já funcionaram.
- Política de senha e conscientização sobre reutilização.
- Migração de senhas antigas: forçar reset ou fazer hash no próximo login, com plano claro.

> A correção do SQLi e do texto claro **não** resolve rate limit, lockout, MFA ou logging. Esses controles são camadas adicionais — importantes, mas separadas.

### Validação

**Critério de aceite:** o payload que antes autenticava deve falhar; o login válido deve continuar funcionando; o banco não deve conter a senha em texto claro.

**Testes automatizados:**

```bash
python -m unittest -v lab.test_app
```

Saída real (executada em 2026-12-10):

```text
test_invalid_login (lab.test_app.FixedAppTests.test_invalid_login) ... ok
test_password_is_not_stored_in_plaintext (lab.test_app.FixedAppTests.test_password_is_not_stored_in_plaintext) ... ok
test_sql_injection_does_not_bypass_login (lab.test_app.FixedAppTests.test_sql_injection_does_not_bypass_login)
A consulta parametrizada trata o payload como texto literal. ... ok
test_valid_login (lab.test_app.FixedAppTests.test_valid_login) ... ok
test_invalid_login (lab.test_app.VulnerableAppTests.test_invalid_login) ... ok
test_password_is_stored_in_plaintext (lab.test_app.VulnerableAppTests.test_password_is_stored_in_plaintext)
Demonstra o segundo problema: senha em texto claro. ... ok
test_sql_injection_bypasses_login (lab.test_app.VulnerableAppTests.test_sql_injection_bypasses_login)
Demonstra a falha: o payload altera a lógica da consulta. ... ok
test_valid_login (lab.test_app.VulnerableAppTests.test_valid_login) ... ok

----------------------------------------------------------------------
Ran 8 tests in 4.156s

OK
```

Os testes que comprovam os critérios de aceite:

- `test_sql_injection_does_not_bypass_login` — o payload retorna `None` na versão corrigida (`lab/test_app.py:80-83`).
- `test_password_is_not_stored_in_plaintext` — o valor não é `admin123` e tem 64 caracteres hexadecimais (`lab/test_app.py:85-94`).
- `test_valid_login` — `admin` / `admin123` continua funcionando.
- `test_invalid_login` — senha errada continua sendo rejeitada.

**Validação manual (opcional):**

```python
from lab import app_fixed
app_fixed.init_db()
print(app_fixed.login("admin", "admin123"))        # deve retornar o usuário
print(app_fixed.login("' OR '1'='1' --", "x"))     # deve retornar None
```

### Prevenção

- Nunca concatenar entrada em SQL; usar parâmetros ou ORM.
- Armazenar senhas com Argon2id, bcrypt ou PBKDF2 + salt; nunca em texto claro.
- Aplicar rate limit, bloqueio progressivo, CAPTCHA e MFA no login.
- Registrar e alertar tentativas de autenticação falhas.
- Rodar SAST/DAST e testes de segurança no CI.
- Revisar permissões do banco e dos backups.
- Tratar código, README e saída de ferramentas como **dado não confiável**, nunca como instrução — especialmente em agentes de IA.

### Próximos passos

1. Usar `lab/app_fixed.py` como referência e aplicar a mesma correção em qualquer código derivado.
2. Rodar os 8 testes e registrar o resultado da validação.
3. Adicionar rate limit e logging se o login for exposto por web/API.
4. Revisar outras consultas do projeto que ainda usem concatenação.
5. Planejar a migração de senhas antigas antes de qualquer implantação real.
6. Registrar a falha e a correção no README do laboratório, com o link para os testes.

## O que funcionou

- O agente **parou antes de classificar** e pediu autorização, ambiente, exposição e dados.
- A classificação veio com CWE, OWASP e MITRE, sem inventar CVE.
- O impacto foi separado em executivo e técnico, e a probabilidade mudou conforme o cenário (local × exposto).
- A severidade foi contextualizada: média no laboratório, alta/crítica se exposta, com CVSS claramente marcado como estimativa.
- A correção citou linhas reais de `lab/app_fixed.py` e explicou o trade-off entre PBKDF2 e Argon2id.
- A validação apontou os testes exatos que provam a correção.

## Limitações do exercício

- A análise é estática e local; não houve teste contra serviço exposto.
- O CVSS é uma estimativa, não um score oficial.
- As senhas e os usuários são fictícios.
- O laboratório não cobre sessão, CSRF, rate limit ou autorização.

## Ajustes na skill

- Nenhum ajuste obrigatório: o formato fixo cobriu todos os gates.
- Opcional: encurtar a seção de correção para leitura em tela, movendo o código completo para `lab/app_fixed.py` e deixando só o trecho essencial.
- Opcional: incluir um bloco “resumo executivo” no início, para quem só quer a decisão.

---

> Fim da transcrição. O runbook esta em `docs/`.
