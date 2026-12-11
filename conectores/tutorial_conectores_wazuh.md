# Conector — Wazuh

> Parte do [tutorial de Conectores](tutorial_conectores_soc.md) — lê o
> índice primeiro para o estado real da implementação (gestão + Webhook/
> Syslog genéricos implementados; adaptador Pull dedicado a este
> fornecedor **ainda não implementado**, ver aviso no topo do índice).

**Arquitetura relevante:** o Wazuh tem duas peças distintas — o
**Manager** (porta 55000, REST API, trata de autenticação/agentes/regras)
e o **Indexer** (OpenSearch, normalmente porta 9200, onde os alertas
ficam indexados em `wazuh-alerts-*`). A escolha entre Pull e Webhook
determina qual delas usas mais.

## Configuração

| Campo | Valor |
|---|---|
| Tipo | Wazuh |
| Porta (Manager) | 55000 |
| Porta (Indexer, se Pull) | 9200 |
| Autenticação | Utilizador/password da API do Wazuh (não a tua conta pessoal) |
| Modo recomendado | Webhook |

### Como preencher o formulário (Novo Conector / Editar Conector)

> Ver o significado geral de cada campo em
> [tutorial_conectores_soc.md](tutorial_conectores_soc.md#como-preencher-o-formulário-campo-a-campo) —
> aqui só os valores concretos para o Wazuh.

| Campo | O que pôr |
|---|---|
| **Nome** | Livre — ex. `Servidor Wazuh` ou `Wazuh Produção`, se tiveres mais que um. |
| **Tipo** | `Wazuh` (já preenche a Porta com `55000`). |
| **Descrição** | Opcional — ex. "Manager Wazuh do datacenter X". |
| **URL** | O endereço do **Manager** (não o Indexer) — ex. `https://10.0.1.20`. É contra este endereço:porta que "Testar Ligação" faz a verificação básica, mesmo estando a usar Webhook para receber os eventos a sério. |
| **Porta** | `55000` (já vem preenchida) — a porta do Indexer (`9200`) só seria relevante para um futuro adaptador Pull, não se preenche aqui. |
| **Token / API Key** | Utilizador/password da **conta de serviço da API do Wazuh** (não a tua conta pessoal de login no Wazuh) — confirma no ecrã se o campo pede as duas partes juntas (ex. `utilizador:password`) ou só uma; se tiveres dúvida, testa e ajusta conforme o resultado de "Testar Ligação". |
| **Timeout (segundos)** | Mantém o valor por omissão (`10`), a não ser que o Manager esteja atrás de uma ligação lenta (VPN, etc.). |
| **Intervalo de sincronização** | Deixa em branco — o modo recomendado é Webhook, não Pull (ver aviso no índice). |
| **Ativar automaticamente** | Liga, se já tiveres o `ossec.conf`/script de integração prontos (ver "Opção A" abaixo) — caso contrário, desliga até estares pronto para receber eventos a sério. |
| **Verificar certificado TLS** | O Wazuh Manager usa, por omissão de fábrica, um certificado **autoassinado** na API REST — desliga esta opção enquanto não tiveres substituído esse certificado por um válido. Antes de ligares isto num ambiente de produção, troca primeiro o certificado do Manager. |

### Políticas de Incidentes já vêm pré-configuradas

Ao criar um conector do tipo Wazuh, o CMEasy já cria automaticamente 5
Políticas de Incidentes ("Criar Incidente" + "Notificar SOC"), para
Rule IDs reais e conhecidos do conjunto de regras por omissão do Wazuh:

| Rule ID | Categoria | Descrição (Wazuh) |
|---|---|---|
| `5712` | Força bruta | "sshd: brute force trying to get access to the system" (nível 10, depois de 8 falhas em 120s) |
| `31164` | SQL Injection | "SQL injection attempt" |
| `31103` | SQL Injection | "SQL injection attempt" |
| `31105` | XSS | "XSS (Cross Site Scripting) attempt" |
| `31104` | Ataque web | "Common web attack" |

Vê/edita/remove em Conectores → abrir o conector Wazuh → "Política de
Incidentes", como qualquer política criada à mão — isto só te poupa de
teres de saber os Rule IDs de cor logo à partida. Só se aplica a
conectores **novos** do tipo Wazuh (não retroativo a conectores já
existentes, e não se aplica a outros fornecedores — os IDs de regra são
específicos do Wazuh).

## Opção A — Webhook

⚠️ **`<hook_url>` sozinho no `ossec.conf` não envia nada.** Para uma
integração `custom-*`, o Wazuh só passa o `hook_url` como argumento a um
**script** que tem de existir em `/var/ossec/integrations/` com esse
nome exato — é o script que faz mesmo o pedido HTTP. Sem o script, o
`wazuh-integratord` não tem o que executar e nenhum pedido sai do
Wazuh Manager (nada aparece em "Alertas Recebidos" no CMEasy, sem erro
nenhum do lado do Wazuh a avisar disso). Este é o passo mais fácil de
saltar sem querer — os dois passos abaixo são os dois obrigatórios.

### 1. `ossec.conf` do Manager

```xml
<ossec_config>
  <integration>
    <name>custom-cmeasy</name>
    <!-- Troca o endereço/porta, o ID do conector e o token pelos valores
         reais — o próprio CMEasy mostra este URL já pronto a copiar em
         Conectores → abrir o conector Wazuh → secção "Recetores". -->
    <hook_url>http://127.0.0.1:8000/api/conectores/3/webhook?token=AbCdEf123xyz</hook_url>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

⚠️ **Não uses `< >` à volta das partes a substituir dentro deste
ficheiro** — o `ossec.conf` é XML a sério; um `<` sem a tag de fecho
correspondente (ex.: `<token-gerado-...>`) parte o ficheiro com um erro
de "tags desencontradas". Substitui só o texto (endereço, ID, token),
mantendo unicamente as tags verdadeiras `<hook_url>`/`</hook_url>`.

O nome da integração (`custom-cmeasy` acima) tem de começar por
`custom-` e tem de bater certo com o nome do ficheiro do script no
passo 2.

### 2. Criar o script `/var/ossec/integrations/custom-cmeasy`

Este ficheiro **não existe ainda** — tens de o criar tu do zero, na
própria máquina onde está o Wazuh Manager. É um ficheiro de texto normal
(com código Python lá dentro) a que depois vais dar permissão de
execução, para o Wazuh o poder correr como se fosse um pequeno programa.
Os passos abaixo assumem que sabes entrar nessa máquina por SSH (ou que
já tens um terminal aberto nela) com um utilizador que tenha acesso a
`sudo`.

#### 2.1 O que este script faz, em palavras simples

Quando a integração do passo 1 dispara, o Wazuh corre este script
sozinho e entrega-lhe 3 informações (chamadas "argumentos", numerados
`argv[1]`, `argv[2]`, `argv[3]`):

1. `argv[1]` — o caminho de um ficheiro temporário com os dados do
   alerta, em formato JSON.
2. `argv[2]` — uma `api_key` que este script não usa (fica sempre
   vazia).
3. `argv[3]` — o `hook_url` que puseste no `ossec.conf` no passo 1 (o
   URL do CMEasy).

O script abre esse ficheiro temporário, tira de lá só os dados que
interessam (qual a regra que disparou, a gravidade, que máquina foi,
etc.), organiza-os no formato que o CMEasy entende, e envia-os por HTTP
— como se estivesse a preencher e a submeter um formulário sozinho. Se
alguma coisa correr mal (rede em baixo, URL errado, etc.), o script
anota o erro num ficheiro de log, mas nunca deixa isso travar o Wazuh.

#### 2.2 Confirma que a pasta de destino existe

Já na máquina do Wazuh Manager, confirma que a pasta
`/var/ossec/integrations/` existe (é criada automaticamente pela
instalação do Wazuh, não precisas de a criar):

```bash
ls -l /var/ossec/integrations/
```

Se aparecer uma lista de ficheiros (nem que sejam só um ou dois), está
tudo bem, passa ao passo seguinte. Se aparecer um erro do tipo "No such
file or directory", confirma que estás mesmo na máquina do Wazuh Manager
(não do CMEasy) e que o Wazuh está instalado nela.

#### 2.3 Abre um editor de texto para criar o ficheiro

A forma mais simples é o `nano`, que já vem instalado na maioria das
distribuições Linux usadas com o Wazuh:

```bash
sudo nano /var/ossec/integrations/custom-cmeasy
```

O `sudo` é necessário porque essa pasta pertence ao utilizador `root`.
Isto abre um ecrã de edição de texto **vazio**, dentro do próprio
terminal — é normal não aparecer nada ainda.

#### 2.4 Cola o conteúdo do script

Seleciona e copia **todo** o bloco de código abaixo, da primeira linha
(`#!/usr/bin/env python3`) até à última (`main()`), sem cortar nada, e
cola-o dentro do `nano` que abriste no passo anterior. Para colar dentro
de um terminal, o atalho costuma ser **`Ctrl+Shift+V`** (o `Ctrl+V`
normal, sem o Shift, muitas vezes não funciona dentro de uma janela de
terminal):

```python
#!/usr/bin/env python3
"""Integração Wazuh -> CMEasy. Ver resumo/tutoriais/conectores/tutorial_conectores_wazuh.md."""
import json
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

NIVEIS = ((15, "critica"), (12, "alta"), (7, "media"))
LOG_ERROS = "/var/ossec/logs/custom-cmeasy-erros.log"

# Filtro por agente (2026-09-03, confirmado em teste real) — a Wazuh NÃO tem,
# dentro do próprio bloco <integration> do ossec.conf, nenhuma opção nativa
# para restringir por agente (só <level>/<rule_id>/<group>/<event_location> —
# ver "Filtros nativos do lado da Wazuh", mais abaixo). Se o objetivo é só
# recolher os logs da máquina que tem o CMEasy (o caso mais comum — não
# queres o "ruído" de outros agentes que este Manager venha a ganhar no
# futuro), o filtro tem de ser feito aqui. Vazio == sem filtro, todos os
# agentes passam. Com um ou mais IDs, só esses passam — o ID de cada agente
# vê-se em `/var/ossec/bin/agent_control -l` no Manager, ou no ecrã de
# Agentes do próprio Wazuh Dashboard. O Manager conta como o seu próprio
# agente local, id "000".
AGENT_ALLOWLIST = set()  # ex.: {"000"} só para o agente local do Manager

# Certificado autoassinado do CMEasy (ambiente de laboratório/rede privada de
# confiança) — ver "Problema real encontrado e resolvido: certificado
# autoassinado" mais abaixo antes de usar isto contra um CMEasy exposto numa
# rede não confiável. Se o teu CMEasy tiver um certificado válido (produção,
# HTTPS a sério via Nginx/Let's Encrypt), remove esta linha e o `context=`
# na chamada a `urlopen()` mais abaixo — não precisas disto nesse caso.
CONTEXTO_TLS = ssl._create_unverified_context()


def mapear_severidade(nivel):
    for minimo, severidade in NIVEIS:
        if nivel >= minimo:
            return severidade
    return "baixa"


def registar_erro(msg):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with open(LOG_ERROS, "a", encoding="utf-8") as f:
            f.write(f"{timestamp} {msg}\n")
    except OSError:
        pass  # se nem isto for possível, não há mais nada a fazer


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        alerta = json.load(f)
    hook_url = sys.argv[3]

    agente_id = alerta.get("agent", {}).get("id", "")
    if AGENT_ALLOWLIST and agente_id not in AGENT_ALLOWLIST:
        return  # agente fora da lista permitida — não envia nada ao CMEasy

    rule = alerta.get("rule", {})
    agent = alerta.get("agent", {})
    payload = {
        "rule_id": str(rule.get("id", "")),
        "grupo": ",".join(rule.get("groups", []) or []),
        "severity": mapear_severidade(int(rule.get("level", 0))),
        "machine": agent.get("name", ""),
        "description": rule.get("description", ""),
        "category": "custom",
        "tags": alerta.get("location", ""),
    }

    corpo = json.dumps(payload).encode("utf-8")
    pedido = urllib.request.Request(
        hook_url, data=corpo, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        resp = urllib.request.urlopen(pedido, timeout=10, context=CONTEXTO_TLS)
        resp.read()
    except urllib.error.HTTPError as e:
        registar_erro("HTTP " + str(e.code) + ": " + e.read().decode(errors="replace")[:300])
    except Exception as e:
        registar_erro(type(e).__name__ + ": " + str(e))


if __name__ == "__main__":
    main()
```

Nota sobre o que este script faz em caso de erro: ao contrário de uma
primeira versão (que engolia qualquer falha em silêncio, `except
Exception: pass`, para nunca travar o `wazuh-integratord`) — esta versão
continua a não deixar nenhuma exceção travar o integrator, mas regista os
**erros** (não os sucessos, para não crescer sem limite) em
`/var/ossec/logs/custom-cmeasy-erros.log`. A versão totalmente silenciosa
escondeu, numa depuração real desta integração, o facto de tudo estar a
funcionar — o problema era só um Filtro de Receção do CMEasy a rejeitar
os eventos de teste (ver aviso na secção "Testar e validar" abaixo). Sem
nenhum registo de erro nem de sucesso, essa distinção era impossível de
ver de fora.

#### 2.4.1 Filtros nativos do lado da Wazuh (opcional, confirmado em teste real)

Além do filtro por agente no script (acima), o próprio `ossec.conf` sabe
restringir **quais alertas chegam sequer a chamar o script**, através de
três tags opcionais dentro do bloco `<integration>` do passo 1 —
confirmado com testes reais (contagens antes/depois no CMEasy, disparando
eventos que deviam e não deviam passar):

```xml
<integration>
  <name>custom-cmeasy</name>
  <hook_url>http://127.0.0.1:8000/api/conectores/3/webhook?token=AbCdEf123xyz</hook_url>
  <alert_format>json</alert_format>
  <rule_id>5402</rule_id>     <!-- só este Rule ID -->
  <!-- OU: <group>pam</group> — só alertas deste grupo de regras -->
  <!-- OU: <level>7</level> — só alertas de nível 7 ou superior -->
</integration>
```

- **`<rule_id>`** — lista separada por vírgulas de Rule IDs. Testado com
  `<rule_id>5402</rule_id>` ("sudo bem-sucedido para root"): disparados 3
  eventos de outro Rule ID (login SSH puro) e 1 do 5402 — só o 5402 chegou
  ao CMEasy.
- **`<group>`** — filtra pelo grupo da regra (`rule.groups` no JSON do
  alerta). Testado com `<group>pam</group>`: eventos de login/logout PAM
  passaram, comandos `sudo` e logins SSH puros (grupos "sudo"/"sshd", não
  "pam") ficaram todos de fora, mesmo tendo acontecido.
- **`<level>`** — só alertas com nível igual ou superior ao indicado
  (`<level>3</level>` é o mais permissivo — deixa passar praticamente
  tudo; é o valor usado no exemplo do passo 1).

Usa **`<rule_id>`/`<group>`/`<level>`** para reduzir o volume de eventos
que chegam a correr o script (mais eficiente — menos processos Python a
arrancar por segundo num Manager com muito tráfego); usa o
**`AGENT_ALLOWLIST`** do script (secção 2.4 acima) para restringir por
agente, já que a Wazuh não oferece isso nativamente. Os dois mecanismos
são independentes e combinam-se sem problema — por exemplo, `<level>7</level>`
no `ossec.conf` **e** `AGENT_ALLOWLIST = {"000"}` no script, ao mesmo
tempo.

⚠️ Depois de mudar `<rule_id>`/`<group>`/`<level>` no `ossec.conf`, reinicia
o Manager (`sudo systemctl restart wazuh-manager`, passo 2.8). Já mudar só
o `AGENT_ALLOWLIST` dentro do próprio script **não** precisa de reiniciar
nada — o `wazuh-integratord` lê o script do disco a cada alerta.

#### 2.5 Grava o ficheiro e sai do editor

Ainda dentro do `nano`, com o script já colado:

1. Prime **`Ctrl+O`** (a letra "O", não o número zero — "O" de "Output",
   ou seja, gravar). Vai aparecer, em baixo, a confirmar o nome do
   ficheiro.
2. Prime **`Enter`** para confirmar (o nome já vem certo, não precisas de
   escrever nada).
3. Prime **`Ctrl+X`** para sair do editor e voltar ao terminal normal.

(Se preferires usar outro editor que já conheças, como `vim` ou
`gedit`, a forma de gravar é diferente — o importante é o resultado
final ficar guardado exatamente no caminho
`/var/ossec/integrations/custom-cmeasy`.)

#### 2.6 Torna o ficheiro executável, com o dono e grupo certos

De volta ao terminal (já fora do editor), corre estes dois comandos. O
Wazuh só executa scripts com exatamente estas permissões — sem isto, o
ficheiro fica lá guardado, mas o Wazuh nunca chega a correr:

```bash
sudo chmod 750 /var/ossec/integrations/custom-cmeasy
sudo chown root:wazuh /var/ossec/integrations/custom-cmeasy
```

O que cada comando faz:

- **`chmod 750`** — define quem pode ler/escrever/executar o ficheiro:
  o dono (`root`) pode tudo (ler, escrever, executar); o grupo
  (`wazuh`) só pode ler e executar; qualquer outro utilizador não tem
  acesso nenhum.
- **`chown root:wazuh`** — define o **dono** do ficheiro como `root` e
  o **grupo** como `wazuh` (o grupo com que o processo do Wazuh corre no
  sistema) — é essa combinação de dono/grupo/permissões que o
  `wazuh-integratord` espera encontrar antes de aceitar correr um
  script de integração.

#### 2.7 Confirma que ficou tudo certo

```bash
ls -l /var/ossec/integrations/custom-cmeasy
```

Deve aparecer uma linha parecida com esta:

```text
-rwxr-x--- 1 root wazuh 1847 ago  3 10:00 /var/ossec/integrations/custom-cmeasy
```

Confirma três coisas nessa linha: o dono é `root`, o grupo é `wazuh`, e
as primeiras letras são `-rwxr-x---` (o `x` a seguir a `rwx` e a `r-`
confirma que é executável para o dono e para o grupo). Se vires isto,
está tudo certo.

#### 2.8 Reinicia o Wazuh Manager para aplicar as alterações

```bash
sudo systemctl restart wazuh-manager
```

Este único comando aplica de uma vez as alterações do passo 1
(`ossec.conf`) e deste passo 2 (o script novo) — não precisas de reiniciar
duas vezes.

⚠️ Sem o `chmod`/`chown` do passo 2.6 exatamente corretos, o
`wazuh-integratord` recusa-se a executar o script — e não avisa alto
sobre isso. Confirma sempre pelo lado do CMEasy ("Alertas Recebidos" a
subir), não só pela ausência de erros no Wazuh (ver secção "Testar e
validar", abaixo, para uma forma mais direta de confirmar que o script
está mesmo a correr).

#### 2.9 Problema real encontrado e resolvido: certificado autoassinado (`CERTIFICATE_VERIFY_FAILED`)

Cenário confirmado numa depuração real: `ossec.conf` correto, script com
permissões corretas, `wazuh-manager` reiniciado depois de tudo — e mesmo
assim nenhum alerta chegava ao CMEasy. O `ossec.log` mostrava sempre
`DEBUG: Command ran successfully` para cada alerta, o que **não** queria
dizer que o pedido HTTP tinha sido bem-sucedido — só que o script Python
tinha terminado sem crashar (o script nunca deixa uma exceção travar o
Wazuh, ver nota acima). A causa real só apareceu no log de erros do
próprio script:

```bash
cat /var/ossec/logs/custom-cmeasy-erros.log
```

```text
URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1007)>
```

**Diagnóstico**: o `hook_url` no `ossec.conf` usava `https://`, e o CMEasy
estava mesmo a responder em HTTPS naquela porta — mas com um certificado
**autoassinado** (comum num CMEasy de laboratório/rede privada, sem Nginx/
Let's Encrypt à frente). Tanto o `urllib` do Python (usado pelo script)
como o `curl` (usado para confirmar) recusam-se, por omissão, a confiar
num certificado autoassinado — por isso o pedido nunca chegava a
completar-se, mesmo com a rede e tudo o resto corretos. Confirmado com:

```bash
curl -v -m 5 https://<ip-do-cmeasy>:8000/api/conectores/<id>/webhook?token=<token>
```

que mostrou `SSL certificate problem: self-signed certificate` — a mesma
causa, do lado do `curl`.

**Correção aplicada** (aceitável só em rede privada de confiança — ver
aviso de segurança abaixo): passar um contexto SSL sem verificação de
certificado à chamada `urlopen()`, através da constante `CONTEXTO_TLS`
já incluída no script acima (`ssl._create_unverified_context()`, usada em
`urllib.request.urlopen(pedido, timeout=10, context=CONTEXTO_TLS)`). Não
é preciso reiniciar o `wazuh-manager` depois de editar só o script — o
`wazuh-integratord` invoca-o de novo, do disco, a cada alerta.

⚠️ **Aviso de segurança**: `CONTEXTO_TLS` desativa por completo a
verificação do certificado do CMEasy para este script — aceitável numa
rede privada isolada (como o cenário de teste acima, `10.0.1.0/24`), mas
**nunca** uses isto contra um CMEasy acessível a partir de uma rede não
confiável — sem verificação de certificado, um atacante na mesma rede
poderia fazer-se passar pelo CMEasy e receber/forjar alertas. Para
produção, a correção correta é dar ao CMEasy um certificado válido (ex.
Let's Encrypt, se o CMEasy for acessível publicamente, ou uma CA interna
já confiada pela máquina do Wazuh Manager) e **remover** `context=
CONTEXTO_TLS` da chamada, voltando à verificação normal.

**Lacuna encontrada e corrigida durante esta mesma depuração**: o script
original não gravava a data/hora em `custom-cmeasy-erros.log`, só a
mensagem de erro — o que tornou impossível, na prática, distinguir uma
linha de erro **antiga** (de antes de uma correção) de uma **nova** (que
prova que o problema persiste). A versão do script já incluída acima
(secção 2.4) já grava um timestamp UTC no início de cada linha (via
`registar_erro()`); se copiaste o script antes desta correção, atualiza-o
com a versão atual — mais fácil ainda, `sudo truncate -s 0
/var/ossec/logs/custom-cmeasy-erros.log` antes de cada novo teste
resolve a mesma ambiguidade sem precisares de atualizar o script.

## Página de detalhe do conector (Recetores, Filtros, Política) — específico do Wazuh

> Ver o significado geral de cada botão/campo desta página em
> [tutorial_conectores_soc.md](tutorial_conectores_soc.md#página-de-detalhe-do-conector--como-funciona-e-como-preencher) —
> aqui só o que é específico de usares um conector Wazuh.

- **Botões (Testar Ligação / Sincronizar Agora / Ativar-Desativar /
  Editar / Eliminar)** — funcionam tal como descrito no índice, sem
  nenhuma particularidade do Wazuh. Lembra-te só que **Sincronizar
  Agora** não faz nada de útil hoje (sem adaptador Pull), mesmo estando
  disponível no ecrã.
- **Recetores** — o URL do Webhook mostrado aqui é exatamente o
  `hook_url` que colaste no `ossec.conf`, no passo 1 da secção "Opção A"
  acima. Se recriares o conector (eliminar + criar de novo), o token
  muda e tens de atualizar o `ossec.conf` com o novo URL — o antigo
  passa a devolver `401`.
- **Filtros de Receção** — [Refactor 2026-09-03] este formulário só sabe
  filtrar por **Severidade** hoje (Baixa/Média/Alta/Crítica) — os outros
  tipos que existiam antes (Rule ID, Grupo, Agente, Hostname, Categoria,
  Tags) foram removidos: filtrar por agente/regra/grupo faz mais sentido
  do lado da Wazuh, na origem (ver "Filtros nativos do lado da Wazuh" e
  `AGENT_ALLOWLIST`, secção 2.4 acima) do que aqui, depois de já ter
  saído do Manager. Por omissão, sem nenhum filtro configurado, chegam
  eventos de todas as severidades — cria um filtro "Receber apenas" só
  se quiseres mesmo restringir. Desde este refactor, um evento
  descartado por um filtro **não chega a lugar nenhum** — nem a Logs de
  Segurança nem a Alertas (antes só afetava Alertas; Logs de Segurança
  recebia sempre tudo, mesmo filtrado). Passa o rato ou clica no ícone
  "i" ao lado do título "Filtros de Receção" no próprio CMEasy para ver
  este resumo sem sair da página.
- **Política de Incidentes** — o campo **Rule ID** corresponde
  exatamente ao `rule.id` do Wazuh (o número que aparece em
  `rule.id` no JSON do alerta, e que também vês no próprio Wazuh
  Dashboard/dashboard de alertas). Para o Wazuh, **não precisas
  normalmente de criar estas políticas à mão** — ver "Políticas de
  Incidentes já vêm pré-configuradas" acima; só cries/edites manualmente
  para Rule IDs que não estejam nessa lista de 5 por omissão.

## Opção B — Pull (referência para implementação futura, não implementado)

1. Autentica no Manager: `POST /security/user/authenticate` (basic auth)
   → devolve um JWT válido por ~15 min. O adaptador teria de renovar isto
   sozinho.
2. Consulta o Indexer: `GET /wazuh-alerts-*/_search`, filtrado por
   `@timestamp` desde a última sincronização, ordenado ascendente,
   paginado para volumes grandes.
3. Cada resultado mapeia assim: `rule.id` → Rule ID, `rule.level` →
   Severidade, `agent.name` → Máquina, `rule.description` → Descrição.

## Testar e validar

1. **Testar Ligação** — confirma só que a porta responde.
2. **Confirma que o script da integração corre mesmo** — o sinal mais
   direto de que falta o script ou os permissions estão errados é
   `/var/ossec/logs/integrations.log` (e `ossec.log`) não teres nenhuma
   linha nova depois de um alerta disparar. Correndo como root:

   ```bash
   tail -f /var/ossec/logs/integrations.log /var/ossec/logs/ossec.log
   ```

   e só depois gera o evento de teste (passo seguinte) — deves ver o
   Wazuh a mencionar `custom-cmeasy`. Podes também correr o script à
   mão para testar isolado do Wazuh — mas `/var/ossec/logs/alerts/alerts.json`
   é **JSON Lines** (um alerta por linha, não um único documento JSON),
   por isso não dá para apontar o script direto a esse ficheiro
   (`json.load()` só lê um documento inteiro; dá erro "Extra data" ao
   chegar ao segundo alerta). Extrai só uma linha primeiro:

   ```bash
   tail -n 1 /var/ossec/logs/alerts/alerts.json > /tmp/alerta_teste.json
   python3 /var/ossec/integrations/custom-cmeasy /tmp/alerta_teste.json "" "http://127.0.0.1:8000/api/conectores/3/webhook?token=AbCdEf123xyz" ""
   ```

   (Isto é só para o teste manual — quando o Wazuh chama o script a
   sério via `wazuh-integratord`, já lhe passa um ficheiro temporário
   com um único alerta, não o `alerts.json` inteiro.)

   Se isto não fizer "Alertas Recebidos" subir no CMEasy, o problema é
   no script/URL/token, não no Wazuh; se fizer, o problema estava só na
   integração do lado do Wazuh (nome/permissões/reinício em falta).

   ⚠️ **`integrations.log` fica vazio por omissão mesmo quando tudo
   está a funcionar** — o `wazuh-integratord` só regista atividade de
   rotina em modo debug. Se precisares mesmo de ver o que se passa
   (script a correr, erro de sintaxe, etc.), liga o debug temporariamente:

   ```bash
   echo "integrator.debug=2" >> /var/ossec/etc/local_internal_options.conf
   systemctl restart wazuh-manager
   ```

   e desliga outra vez no fim (apaga a linha do ficheiro e reinicia),
   para não encher `ossec.log` com `jqueue_next()` a cada segundo
   indefinidamente.

   ⚠️ **`DEBUG: Command ran successfully` não significa que o pedido
   HTTP chegou ao CMEasy** — só significa que o script Python terminou
   sem crashar (código de saída 0). O script está escrito para nunca
   deixar uma exceção travar o `wazuh-integratord` — qualquer falha do
   pedido em si (rede, TLS, autenticação) fica só registada em
   `/var/ossec/logs/custom-cmeasy-erros.log`, nunca no `ossec.log`. Se
   vires "Command ran successfully" mas "Alertas Recebidos" continuar
   em `0` no CMEasy, o próximo sítio a olhar é sempre este ficheiro:

   ```bash
   cat /var/ossec/logs/custom-cmeasy-erros.log
   ```

   (ver "Problema real encontrado e resolvido: certificado autoassinado",
   acima, para um caso concreto encontrado exatamente desta forma.)
3. ⚠️ **"Alertas Recebidos" a ficar em `0` nem sempre é falha —
   confirma se não é um dos filtros (Severidade no CMEasy, ou
   `AGENT_ALLOWLIST`/`<rule_id>`/`<group>`/`<level>` do lado da Wazuh) a
   fazer exatamente o que lhe pediste.** Se tiveres `AGENT_ALLOWLIST`
   configurado no script (secção 2.4 acima), o evento de teste tem de
   vir mesmo de um agente da lista — gerar uma falha de SSH a partir do
   **próprio Wazuh Manager** conta como o agente local dele (`agente
   000`, nome do Manager), que pode não estar na lista se configuraste
   isto a pensar noutra máquina. Do lado do CMEasy, confirma pela
   resposta do webhook: um pedido aceite mas descartado por um filtro de
   Severidade devolve `{"ok": true, "filtered": true, ...}` — `200`, não
   erro nenhum, mas **desde o refactor de 2026-09-03, nem sequer aparece
   em Logs de Segurança** (antes só não virava Alerta; agora não é
   recebido de todo). Gera o evento de teste na máquina/com a gravidade
   certa para o que tiveres configurado.
4. **Validação a sério** — o evento de teste tem de corresponder mesmo a
   uma regra do Wazuh, não pode ser uma mensagem qualquer. Uma mensagem
   genérica via `logger -p authpriv.alert "..."` normalmente **não**
   dispara nenhuma regra (confirmado em teste real — nunca chega a gerar
   alerta). Duas formas que funcionam de facto, a correr **na máquina do
   agente que queres testar** (não no Manager, ver aviso no ponto 3
   acima):

   - **Sem precisar de SSH instalado** — `logger` a fingir uma linha de
     log do `sshd`, no formato exato que o Wazuh já sabe reconhecer
     (confirmado em teste real, dispara a regra `5710` "Attempt to login
     using a non-existent user" tal como uma tentativa a sério):

     ```bash
     logger -t sshd "Invalid user testeuser999 from 203.0.113.5 port 54321"
     ```

     (troca o IP/utilizador à vontade, só o formato da frase importa)
   - **Se tiveres SSH instalado**, uma falha real serve na mesma:

     ```bash
     ssh utilizador-que-nao-existe@<ip-da-maquina-com-o-agente>
     ```

   Confirma sempre em `/var/ossec/logs/alerts/alerts.json` que uma
   entrada nova apareceu antes de assumires que o problema está na
   integração — se não aparecer nada ali, o Wazuh nem chegou a gerar o
   alerta, e a integração nunca seria chamada de qualquer forma.
5. Confirma no CMEasy, em "Últimos Alertas": o evento aparece com o Rule
   ID esperado, severidade correta, e a máquina certa — não só que "algo"
   chegou.
6. Se tiveres uma Política de Incidentes configurada para esse Rule ID
   ("Criar incidente"), confirma que o Incidente foi mesmo criado, com o
   alerta lá associado.
