# Tutorial — Adicionar, testar e validar Conectores no CMEasy

> ⚠️ **Estado real da implementação (ver `resumo/resumo.md`, secção 48):**
> a gestão de conectores (criar/editar/eliminar, testar ligação, ativar/
> desativar, Filtros de Receção, Política de Incidentes) está **implementada
> e testada**, tal como os dois recetores genéricos — **Webhook** (token
> próprio por conector) e **Syslog/UDP** (thread própria por conector
> ativo). Estes dois recebem eventos a sério e criam Alertas/Incidentes
> reais.
>
> **O que NÃO está implementado**: nenhum adaptador **Pull** dedicado a um
> fornecedor específico (Wazuh/Splunk/Sentinel/Elastic/QRadar) — "Sincronizar
> Agora" devolve sempre uma nota honesta a dizer que não há Pull automático
> para esse tipo, em vez de fingir que foi buscar dados. As secções
> "Opção B — Pull" de cada ficheiro abaixo descrevem como esse adaptador
> **deveria** funcionar quando for construído — servem de referência para
> essa implementação futura, não de instruções para usar hoje.
>
> **Sobre o Webhook genérico**: o recetor `POST /api/conectores/{id}/webhook`
> já funciona a sério, mas espera sempre o mesmo formato JSON do CMEasy
> (`rule_id`, `grupo`, `severity`, `machine`, `description`, `category`,
> `tags`) — **não** o formato nativo de cada fornecedor. Apontar o Wazuh/
> Splunk diretamente para este URL só funciona se o payload que esse
> fornecedor envia já vier nesse formato (ex.: através de uma automação/
> script que faças tu a transformar o evento nativo antes de o enviar).
> Cada ficheiro de fornecedor abaixo assinala isto explicitamente na secção
> de Webhook.
>
> Atualiza os ficheiros desta pasta à medida que cada adaptador Pull for
> sendo construído a sério — se algum detalhe aqui descrito mudar durante
> essa implementação, corrige lá também, para o tutorial não ficar
> desatualizado em relação ao código.

## Antes de começar

- Precisas de uma conta com papel **SOC** ou **Administrador** — "Gerir
  Conectores" é uma das ações do perfil SOC (ver
  `resumo/soc_monitoring/plano_perfil_soc/01_visao_geral_perfis_dashboard.md`, secção "Perfil SOC").
- Precisas de acesso de rede desta máquina (onde o CMEasy corre) até à
  ferramenta de segurança externa — confirma isso primeiro com um `ping`/
  `curl` simples à porta em causa, antes de sequer abrir o CMEasy. Um
  conector "Offline" por falha de rede é o problema mais comum, e o mais
  fácil de descartar cedo.
- Tem à mão as credenciais da API da ferramenta (não a tua password
  pessoal de login nela) — a maioria das integrações abaixo usa uma conta
  de serviço/API dedicada, não a tua conta de utilizador normal. (Estas
  credenciais só são pedidas hoje pelo formulário — ainda não há nenhum
  adaptador que as use de facto, ver aviso acima.)

## Fluxo geral (igual para qualquer tipo de conector)

1. **CMEasy DashBoard (web) → Conectores → Novo Conector**.
2. Escolhe o **Tipo** — o formulário preenche automaticamente porta e modo
   de sincronização recomendado por omissão (ver o ficheiro do teu
   fornecedor para os valores exatos).
3. Preenche **Nome**, **URL**, **Porta** e as credenciais pedidas — nunca
   precisas de editar ficheiros à mão nem escrever JSON/YAML; é sempre um
   formulário validado (ver campo a campo na secção seguinte).
4. Clica **Testar Ligação** antes de guardar — confirma que a porta
   responde (`socket.create_connection`, sem autenticação por fornecedor)
   e mede o tempo de resposta, mas **não confirma que os dados chegam bem
   mapeados** (ver "Como validar a sério" mais abaixo).
5. Guarda e ativa. Para **Webhook**, configura já o lado do fornecedor
   (ou uma automação intermédia) para enviar para o URL do conector; para
   **Syslog**, aponta a origem para a porta de escuta configurada.
6. Confirma no cartão do conector: estado 🟢, "Última sincronização"
   recente, "Alertas Recebidos" a subir.

## Como preencher o formulário (campo a campo)

Este é o mesmo formulário usado para **Novo Conector** e para **Editar
Conector** — os campos são idênticos, só muda se ficam vazios (novo) ou
já preenchidos (editar).

| Campo | O que é | Como preencher |
|---|---|---|
| **Nome** | Etiqueta livre, só para reconheceres o conector nos teus cartões/listas — não tem efeito técnico nenhum. | Um nome que te diga algo à distância, ex. `Servidor Wazuh`, `Splunk Produção`. Evita nomes genéricos tipo `Conector 1` se tiveres mais que um do mesmo tipo. |
| **Tipo** | O fornecedor/protocolo de origem dos eventos (Wazuh, Splunk, Sentinel, Elastic, QRadar, Syslog, ou API Personalizada). Determina a porta e o texto de ajuda predefinidos, e que Políticas de Incidentes vêm pré-configuradas (só o Wazuh tem isso hoje — ver o [tutorial do Wazuh](tutorial_conectores_wazuh.md)). | Escolhe o tipo real da tua ferramenta. Se a tua ferramenta não estiver na lista, usa **API Personalizada** e segue o [tutorial correspondente](tutorial_conectores_api_personalizada.md). Depois de criado, o Tipo não deve ser trocado — cria antes um conector novo se mudares de ferramenta. |
| **Descrição** | Texto livre, opcional — só aparece a quem abrir o conector para o editar. | Usa para contexto interno: para que serve, quem o configurou, ligação a que ambiente (ex. "Wazuh do datacenter de Lisboa, agentes de produção"). Podes deixar em branco sem problema. |
| **URL** | O endereço onde a ferramenta de segurança responde — normalmente o domínio/IP, sem porta e sem caminho. | Introduz sempre `https://` (ou `http://` só em rede de confiança/testes) seguido do domínio ou IP, ex. `https://siem.exemplo.com` ou `https://10.0.1.20`. Não acrescentes a porta aqui — isso vai no campo **Porta** a seguir. Confirma primeiro com um `ping`/`curl` a partir da máquina do CMEasy, antes de guardares (ver "Antes de começar", acima). |
| **Porta** | A porta TCP onde a API/serviço da ferramenta escuta. | Já vem preenchida com o valor por omissão do Tipo escolhido (ex. `55000` para Wazuh) — só muda se a tua instalação usar mesmo uma porta diferente da predefinida. Confirma o valor certo no ficheiro do teu fornecedor. |
| **Token / API Key** | Credencial de autenticação junto da ferramenta — o campo aparece sempre oculto (fundo amarelo), com o ícone de "olho" para mostrares o valor antes de guardar. | Usa sempre uma **credencial de serviço/API dedicada**, nunca a tua password pessoal de login na ferramenta — muitas ferramentas (Wazuh incluído) distinguem as duas. Cola aqui o token/chave tal como a ferramenta o gerou, sem espaços a mais. Depois de guardado, o valor real só volta a ficar visível através do ícone de "olho" — não é reenviado ao browser em texto simples em cada carregamento da página. |
| **Timeout (segundos)** | Quanto tempo o CMEasy espera por resposta da ferramenta antes de desistir de um pedido (ex. ao clicar "Testar Ligação" ou "Sincronizar Agora"). | O valor por omissão (`10`) serve para a maioria dos casos. Só aumenta se a tua ferramenta for lenta a responder de forma consistente (ex. atrás de uma VPN lenta) — um valor muito baixo faz "Testar Ligação" falhar por timeout mesmo com a ferramenta a funcionar bem. |
| **Intervalo de sincronização (segundos, opcional)** | De quanto em quanto tempo o CMEasy tentaria ir buscar dados novos, no modo Pull. | **Deixa em branco hoje** — nenhum fornecedor tem ainda um adaptador Pull implementado (ver aviso no topo deste documento), por isso este valor não tem efeito prático nos conectores Webhook/Syslog, que recebem os eventos em vez de irem buscá-los. |
| **Ativar automaticamente** (interruptor) | Se o conector fica já **ativo** assim que é guardado, ou se fica criado mas desligado até ativares manualmente. | Deixa **ligado** (predefinição) se já tens tudo pronto do lado da ferramenta (URL/porta corretos, credenciais válidas) e queres começar a receber eventos de imediato. Desliga só se ainda estiveres a preparar a integração e não quiseres que o conector comece a aceitar eventos já. |
| **Verificar certificado TLS** (interruptor) | Se o CMEasy valida o certificado HTTPS da ferramenta antes de confiar na ligação. | Mantém **ligado** sempre que a ferramenta tiver um certificado válido (emitido por uma entidade reconhecida) — é a opção segura e a predefinição. **Desliga só** se estiveres a testar contra um servidor com certificado autoassinado (ex. um Wazuh de laboratório) — nunca desligues isto contra um servidor de produção real, porque deixa de detetar um certificado falsificado. |

No fim: **Guardar Conector** grava e aplica tudo o que preencheste;
**Cancelar** fecha o formulário sem guardar nada (nem cria o conector, nem
altera um já existente que estivesses a editar).

## Página de detalhe do conector — como funciona e como preencher

Depois de criares um conector (ou ao abrires um já existente na lista),
entras nesta página. Está dividida em quatro partes: os botões de ação, o
painel de estado (só leitura), os Recetores, e os dois formulários de
regras (Filtros de Receção e Política de Incidentes).

### Botões de ação

| Botão | O que faz |
|---|---|
| **Voltar aos Conectores** | Sai desta página, sem alterar nada, e volta à lista de todos os conectores. |
| **Testar Ligação** | Confirma só que a porta responde (ver "Como validar a sério", abaixo) — não confirma autenticação nem que os dados chegam bem mapeados. |
| **Sincronizar Agora** | Só tem efeito real para o modo Pull — hoje, sem nenhum adaptador Pull implementado (ver aviso no topo deste documento), devolve sempre uma nota a dizer que não há sincronização automática para este tipo, em vez de fingir que foi buscar dados. |
| **Ativar / Desativar** | Alterna o conector entre ativo e inativo, sem apagar nada. O texto do botão mostra sempre a **ação seguinte** disponível — se vês "Desativar", é porque o conector está atualmente ativo; depois de clicares, o mesmo botão passa a mostrar "Ativar". Um conector desativado deixa de aceitar eventos (Webhook/Syslog) até seres reativado. |
| **Editar** | Abre o formulário de edição (ver secção anterior) com os valores atuais já preenchidos. |
| **Eliminar** | Apaga o conector em definitivo — normalmente pede confirmação antes de avançar, por ser uma ação irreversível. Elimina também as regras de Filtros de Receção e Política de Incidentes associadas a este conector; os Alertas/Incidentes já criados a partir dele não são apagados. |

### Painel de estado (só leitura — não se edita aqui)

Estes campos são calculados automaticamente pelo CMEasy — não há nada
para preencher, servem só para diagnóstico:

| Campo | O que significa |
|---|---|
| **Tipo** | O fornecedor escolhido na criação (ver secção anterior). |
| **Estado** | 🟢 Online / 🟡 Aviso / 🔴 Offline — resultado do último "Testar Ligação" (automático ou manual). |
| **Última sincronização** | Data/hora da última vez que o conector comunicou com sucesso — para Webhook/Syslog, atualiza sempre que chega um evento aceite. |
| **Último alerta recebido** | Descrição do alerta mais recente aceite por este conector; `—` se ainda não recebeu nenhum. |
| **Último erro** | Última falha registada (ex. timeout, TLS inválido); `Nenhum` se nunca falhou. |
| **Tempo de resposta** | Latência medida no último "Testar Ligação". |
| **Alertas recebidos** | Contagem real de Alertas criados a partir deste conector — sobe sempre que um evento é aceite (não filtrado). |
| **Incidentes criados** | Contagem real de Incidentes gerados a partir de alertas deste conector, via Política de Incidentes. |
| **Ativo desde** | Data/hora em que o conector foi ativado pela última vez. |
| **Estado da autenticação** | `OK` se as credenciais (Token/API Key) foram aceites da última vez que foram usadas; mostra o erro em caso de falha. |
| **Versão da API** | Versão da API do fornecedor, quando há um adaptador dedicado que a consiga ler; `— (sem adaptador dedicado nesta fase)` para todos os fornecedores hoje (ver aviso no topo). |

### Recetores

Mostra o **URL do Webhook** já pronto a copiar, no formato
`.../api/conectores/<id>/webhook?token=<token>`. É este URL que configuras
do lado da ferramenta de segurança (ou de uma automação intermédia) para
ela enviar eventos para o CMEasy — ver o tutorial do teu fornecedor para
onde colar exatamente este URL.

⚠️ **Trata este URL como uma credencial** — quem o tiver consegue criar
Alertas neste conector. Não o partilhes fora do necessário, e não assumas
que é o mesmo token depois de eliminares e recriares o conector: o token
muda sempre que o conector é recriado (ver "Resolução de problemas
comuns", abaixo, para o erro `401` associado a usar um token antigo).

### Filtros de Receção — como preencher

Controlam **quais eventos recebidos são aceites** por este conector — e,
desde o refactor de 2026-09-03, um evento descartado por aqui **não chega
a lugar nenhum** (nem Alertas, nem Logs de Segurança; ver "'Alertas' vs
'Logs de Segurança'", mais abaixo, para o que mudou). Cada linha já
criada aparece como `Receber apenas — Severidade: Alta` (ou `Ignorar —
...`), com um ✕ para a remover.

[Refactor 2026-09-03] Só existe um campo filtrável hoje —
**Severidade** (Baixa/Média/Alta/Crítica). Os outros que existiam antes
(Rule ID, Grupo, Agente, Hostname, Categoria, Tags) foram removidos deste
formulário: filtrar por agente/regra/grupo passou a ser feito do lado da
própria ferramenta de segurança (na origem, antes de sequer chegar ao
CMEasy) — ver a secção "Filtros nativos"/`AGENT_ALLOWLIST` no tutorial do
teu fornecedor (ex. [Wazuh](tutorial_conectores_wazuh.md)).

Para acrescentar uma regra nova, escolhe a **Severidade**, o **Tipo**
(**Receber apenas** — só aceita eventos com esta severidade, tudo o resto
é descartado; **Ignorar** — descarta eventos com esta severidade, tudo o
resto é aceite) e clica **+ Adicionar**.

⚠️ **"Ignorar" vence sempre sobre "Receber apenas"** quando ambos existem
e um evento corresponde aos dois. Se um conector não tiver nenhum filtro
(estado por omissão), aceita eventos de **todas** as severidades. Um
pedido aceite pela ligação mas descartado por um filtro devolve sempre
`{"ok": true, "filtered": true, ...}` (HTTP `200`) — não é um erro, é o
filtro a fazer exatamente o que lhe pediste. Passa o rato ou clica no
ícone "i" ao lado do título "Filtros de Receção", no próprio CMEasy, para
ver este resumo sem sair da página.

### Política de Incidentes — como preencher

Controla o que acontece quando chega um alerta com um determinado **Rule
ID**. Cada linha já criada aparece como `Rule ID 5712 — Criar incidente,
Notificar SOC`, com um ✕ para a remover.

Para acrescentar uma política nova, preenche a linha em branco no fim e
clica **+ Guardar**:

| Campo | O que preencher |
|---|---|
| **Rule ID** | O identificador exato da regra do teu fornecedor (ex. `5712`) — sem espaços nem texto à volta. |
| **Criar incidente** (caixa de verificação) | Marca se quiseres que um alerta com este Rule ID crie automaticamente um Incidente novo (ou se associe a um já aberto para o mesmo contexto). |
| **Notificar SOC** (caixa de verificação) | Marca se quiseres que a equipa SOC seja avisada quando este Rule ID disparar, independentemente de criar Incidente. |

Podes marcar as duas, só uma, ou nenhuma (a linha fica só como registo,
sem ação automática). Um Rule ID sem nenhuma política configurada ainda
assim gera um Alerta normal — só não dispara nenhuma automação adicional.

> **Nota — Wazuh**: ao criares um conector do tipo Wazuh, o CMEasy já cria
> automaticamente 5 destas políticas para Rule IDs conhecidos do conjunto
> de regras por omissão (força bruta SSH, SQL injection, XSS, ataque web)
> — é o que já vês na imagem de exemplo desta secção. Podes editar ou
> remover qualquer uma delas como as que criares à mão; ver detalhe em
> [Conector — Wazuh](tutorial_conectores_wazuh.md).

## Tutoriais por fornecedor

- [Wazuh](tutorial_conectores_wazuh.md)
- [Splunk](tutorial_conectores_splunk.md)
- [Microsoft Sentinel](tutorial_conectores_sentinel.md)
- [Elastic Security](tutorial_conectores_elastic.md)
- [QRadar](tutorial_conectores_qradar.md)
- [Syslog](tutorial_conectores_syslog.md)
- [API Personalizada](tutorial_conectores_api_personalizada.md)

Para a tabela `connectors` em si (colunas, índices, migrações), ver
[Esquema da Base de Dados](../base_de_dados/tutorial_esquema_tabelas.md#connectors).

## "Alertas" vs "Logs de Segurança" — destinos separados, com uma ponte opcional

⚠️ **Confirmado no código (`api/connectors.py`) — por omissão continuam a
ser dois destinos completamente separados:**

| Tipo de conector | Onde os eventos aparecem por omissão |
|---|---|
| **Webhook** (Wazuh, Splunk, Sentinel, Elastic, API Personalizada) | Só em **Alertas** (`receive_webhook()` insere na tabela `alerts`) |
| **Syslog** | Só em **Logs de Segurança** (`_ingest_syslog_line()` insere na tabela `security_logs`) |

Isto continua a ser comportamento normal do código, não uma falha de
configuração — a **Política de Incidentes** de um conector só decide o
que acontece em **Alertas**, nunca em Logs de Segurança.

> **Atualização (2026-08-04):** qualquer conector (Webhook ou Syslog) pode
> agora, opcionalmente, alimentar **também** Logs de Segurança em bruto —
> ativa "Trazer em bruto para Logs de Segurança" no modal "Fontes" da
> página Logs de Segurança (ou `POST /api/conectores/{id}/bruto`). O
> mesmo evento continua a poder gerar (ou não) um Alerta normalmente, e
> passa a aparecer também como Log de Segurança em bruto
> (`source_type='connector_raw'`). Além disso, a própria página Logs de
> Segurança já sabe ler fontes locais da máquina onde o CMEasy corre
> (SSH/Apache, sem precisar de nenhum conector) — ver o modal "Fontes".
> Ver `resumo/soc_monitoring/plano_acao_expansao_logs_seguranca.md`.
>
> **Correção (2026-09-03), pedido explícito do utilizador:** até aqui,
> este caminho "em bruto" **ignorava sempre** os Filtros de Receção — um
> evento que os filtros descartariam para Alertas continuava sempre a
> aparecer em Logs de Segurança. Isso deixou de ser verdade: os
> **Filtros de Receção agora avaliam-se primeiro**, e um evento
> descartado não chega a lugar nenhum — nem Logs de Segurança em bruto
> nem Alertas. Confirmado em teste real (contagem do conector antes/
> depois, com um filtro "Receber apenas: Alta" ativo — dois eventos de
> severidade baixa disparados, zero chegaram; filtro removido, o
> seguinte já chegou normalmente). Sem nenhum filtro configurado
> (omissão), nada muda — continua tudo a passar, como sempre.

Se precisares só dos dois destinos separados como sempre foi (ex.: Alertas
estruturados de um SIEM **e** logs em bruto de outra origem, sem os
misturar), continua a poder usar **dois conectores diferentes** — um
Webhook e um Syslog — sem ativar o "bruto" em nenhum dos dois.

"Logs de Segurança" também aceita registo manual por um analista SOC
(`POST /api/logs-seguranca`, sem passar por nenhum conector) — útil para
documentar um evento observado fora de qualquer integração automática.

## Como validar a sério (aplica-se a todos os tipos)

"Testar Ligação" só confirma que a porta responde — **nunca confirma que
os dados chegam bem mapeados**. Antes de dar um conector como pronto para
produção:

1. Gera (ou espera por) um evento real do lado da ferramenta de
   segurança, com um Rule ID que conheças.
2. Confirma no CMEasy que o alerta aparece com: o Rule ID certo, a
   severidade certa (não trocada por engano no mapeamento), a máquina
   certa, e dentro do tempo esperado (imediato para Webhook/Syslog).
3. Se houver Política de Incidentes configurada para esse Rule ID
   ("Criar incidente"), confirma que o comportamento esperado aconteceu
   (criou incidente / só guardou / notificou), não só que o alerta em si
   chegou.
4. Confirma "Alertas Recebidos"/"Incidentes Criados" no cartão do
   conector a subir a sério (são contagens reais, `COUNT(*)` às tabelas
   de Alertas/Incidentes filtradas por este conector).

## Resolução de problemas comuns

| Sintoma | Causa provável | O que fazer |
|---|---|---|
| Estado 🔴 Offline logo após criar | Rede/firewall entre o CMEasy e a ferramenta | Confirma `curl`/`telnet` à porta a partir da máquina do CMEasy |
| "Testar Ligação" falha | Porta fechada, ou host/porta errados no formulário | Confirma a porta com `curl`/`telnet` diretamente, fora do CMEasy |
| Webhook devolve `401` | Token errado no URL/cabeçalho `X-CMEasy-Token`, ou o conector foi recriado (token muda) | Confirma o token atual no cartão do conector, não um copiado de antes |
| Webhook devolve `403` | Conector existe e o token está certo, mas está desativado | Ativa o conector antes de enviar eventos |
| Webhook aceita (`201`) mas os campos vêm vazios/errados | O payload enviado não está no formato do CMEasy (`rule_id`/`grupo`/`severity`/`machine`/`description`/`category`/`tags`) — ver aviso no topo deste índice | Transforma o evento nativo do fornecedor para este formato antes de o enviar |
| Liga bem, mas nunca chegam alertas | Filtros de Receção demasiado restritivos para o evento em causa | Revê os Filtros de Receção do conector — "Ignorar" vence sempre sobre "Receber apenas" |
| "Sincronizar Agora" não traz nada de novo | Não há adaptador Pull implementado para nenhum fornecedor ainda (ver aviso no topo) | Usa Webhook ou Syslog em vez de Pull, por agora |
