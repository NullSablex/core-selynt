# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

---

## [Unreleased]

### Security

**Contenção do app: limite de processos, IPC isolado e filtro de chamadas**
- Sem limite de processos, um fork bomb num app enchia a tabela do sistema e
  derrubava o servidor inteiro. Cada app e cada comando passam a ter
  `TasksMax=512`, e a conta toda `TasksMax=2048`
- O app isolado enxergava a memória compartilhada e as filas System V de toda
  a conta, que não passam por arquivo. O sandbox ganha `--unshare-ipc`
- As chamadas de sistema que um app web não usa e que abrem caminho para
  exploits do kernel passam a ser recusadas com `EPERM`: `mount`, `ptrace`,
  `unshare`/`setns` e namespaces no `clone`, módulos do kernel, `bpf`,
  `keyctl`, `perf_event_open`, `userfaultfd` e outras. `clone3` e `io_uring`
  respondem `ENOSYS`, e a biblioteca C cai na alternativa. Vale para apps com
  e sem isolamento e para os comandos npm e do binário
- App que dependa de criar namespaces, como o Chromium do Puppeteer com
  sandbox próprio, precisa rodar com `--no-sandbox`

**Quebra de linha num valor reescrevia o `.app`**
- O `.app` (do root, `chave=valor` por linha) diz o que executar e era
  gravado pelo lado root com os valores do `add` como chegavam; a validação só
  vinha depois da queda de privilégio. Um `--entry` com quebra de linha
  acrescentava `node_version=` ou `cwd=` ao arquivo. O efeito ficava na
  própria conta — o app roda como ela —, mas é o que o `.app` do root existe
  para impedir
- Quem grava o `.app` passa a recusar quebra de linha, `\r` e NUL em
  qualquer chave ou valor, no `add` e em toda atualização

**`.env` lido como root entregava ao app arquivos só do root**
- O app é lançado no lado root, e o `.env` era lido ali, seguindo link: uma
  conta que trocasse o próprio `.env` por um link para um arquivo só do root
  no formato `chave=valor` (um `.my.cnf`, por exemplo) recebia o conteúdo nas
  variáveis do app. Reproduzido em produção com um arquivo de isca em `/root`
- O `.env` passa a ser lido por um processo que é a conta — uid, gid e
  nenhum grupo suplementar. Trocar só o fsuid não bastava: o processo root
  mantém os grupos de quem o chamou, e foi pelo grupo `root` que `/root`
  ainda abria

**`serde_json` com duas vulnerabilidades**
- A 1.0.154 tinha RUSTSEC-2026-0650 (ler `Value` de entrada não confiável pode
  estourar a pilha) e RUSTSEC-2026-0649 (`RawValue` vindo de `Map` pula a
  validação). O core lê JSON de arquivos que a conta controla, como o
  `package.json`. Atualizado para a 1.0.157

**App isolado lia a lista de todas as contas do servidor**
- O sandbox monta o `/etc` inteiro, só leitura, porque o runtime precisa dele
  para DNS e certificados — e com ele vinham `/etc/passwd` e `/etc/group`, o
  mapa que um app invadido usaria para escolher o próximo alvo
- O app passa a ver só root, a própria conta e nobody: o bubblewrap recebe
  versões filtradas por `--ro-bind-data`, montadas por cima. A conta vem do
  dono do diretório da aplicação, e os nomes, do sistema. Vale para apps e
  para jobs npm

**Aplicações sem nenhum limite de CPU**
- Só a memória era limitada: o controle de CPU nem estava ativo no
  `selynt.slice`, e um app — o caso típico é um app invadido minerando —
  podia ocupar o processador inteiro, inclusive o do servidor web e do painel.
  A cota `CPUQuota` do `DirectAdmin` era lida, mas só aparecia nas estatísticas
- O slice de cada conta passa a receber `CPUWeight`, o que liga o controle e,
  sob disputa, divide a CPU com justiça entre as contas e entre o conjunto dos
  apps e o resto do servidor; e `CPUQuota` como teto rígido quando a conta tem
  cota no `DirectAdmin`. Aplicado no start e a cada sincronização, então vale
  também para apps já no ar

**Job npm nascia fora do controle do painel**
- O job era filho do processo que atendeu a requisição e ficava no cgroup do
  DirectAdmin: fora do `selynt.slice` (sem o gancho de `bind()`), sem o limite
  de memória do app, fora da varredura do netguard, e o que ele criasse fora
  do grupo de processos sobrevivia ao "Interromper" e ao tempo limite
- Passa a nascer como serviço próprio do systemd,
  `selynt-<conta>-<app>-job.service`, no slice da conta e rodando como ela:
  herda o gancho de `bind()`, tem o teto de memória do app e é varrido pelo
  netguard. Quando o processo principal termina — por fim normal, tempo
  esgotado ou interrupção — o systemd encerra o cgroup inteiro
  (`KillMode=control-group`), com `SIGINT` primeiro e `SIGKILL` depois de 5s
- O subcomando interno que executa o job recusa rodar fora do cgroup do
  próprio serviço, e revalida o pedido e o preset em vez de confiar na linha
  de comando
- `job-status` informa `interrupted` quando o job morreu sem gravar o
  desfecho; o netguard grava `reason: network_port_forbidden` ao parar um job

**Gravações do lado root seguiam symlink em pastas da conta**
- Parte do trabalho do binário roda como root antes da queda de privilégio e
  grava em pastas onde a conta também escreve (`.run/`, o diretório de estado,
  a pasta `logs` do app). A escrita atômica criava o temporário com nome fixo e
  seguindo symlink, e `chmod`/`chown` também seguiam: um link plantado pela
  conta redirecionava a operação para fora da árvore dela
- O temporário passa a ter nome imprevisível e nasce com
  `O_EXCL | O_NOFOLLOW`; `chmod`/`chown` abrem o caminho sem seguir link e agem
  pelo descritor (`fchmod`/`fchown`), recusando o que não for arquivo comum ou
  diretório. O `chown` recursivo do estado só desce em diretório real e pula
  socket, link e FIFO. Logs, rotação de log e preferência de idioma passam pelo
  mesmo caminho

As falhas abaixo têm a mesma causa: o binário é setuid root e executável por
qualquer um, mas confiava em valores fornecidos pelo próprio chamador —
variáveis de ambiente e caminhos. Qualquer conta local em servidor compartilhado
conseguia explorá-las; todas foram confirmadas em uma instalação real antes da
correção.

**Escalação de privilégio via `USERNAME`**
- `resolve_target_user` lia `USERNAME` do ambiente sem verificar se o chamador
  tinha direito àquele nome, então `USERNAME=vitima core-selynt …` permitia a
  qualquer usuário local operar sobre os apps e o estado de outra pessoa — como
  root, já que o drop de privilégio mira o usuário *resolvido*
- A autoridade passa a vir do uid real (preservado pelo setuid): root e o web
  user do painel podem nomear qualquer conta; os demais agem apenas como si
  mesmos
- Nova `state::caller_is_privileged()` centraliza essa decisão de confiança

**Comandos `admin` sem autenticação**
- Os subcomandos `Admin` estavam documentados como "requires `diradmin`", mas
  não verificavam nada: qualquer usuário local rodava `admin list` e lia o
  inventário de apps de todos os clientes (caminhos de home, domínios, tipos)
- `Admin` agora exige root ou o web user do painel, rejeitando os demais com
  `admin_required`

**Execução de código arbitrário como root via `NVM_DIR`**
- `detect_node_versions` *executa* cada candidato para ler `--version`, e
  aceitava `NVM_DIR` sob `/home/` — o home de todo cliente em servidor
  compartilhado. Alcançado por `save-node-versions`, que roda no prelude como
  root, um `~/versions/node/*/bin/node` plantado seria executado com privilégio
- `NVM_DIR` passa a aceitar apenas `/opt/` e `/usr/local/`; a guarda de `..`
  nunca foi suficiente, pois o próprio caminho do home já satisfazia o filtro

**Controle cruzado de apps via `SELYNT_STATE_DIR`**
- O override validava só o prefixo `/var/lib/selynt_panel/`, então
  `/var/lib/selynt_panel/<outro-usuário>` passava — expondo os apps de outro
  usuário a `list`, e igualmente a `start`, `stop` e `remove`
- O override agora só é aceito de chamador privilegiado; os demais ficam presos
  ao próprio state dir

**`SELYNT_WEB_USER` não é mais definível por chamador sem privilégio**
- Esse valor decide a quem as ACLs são concedidas; passa a ser lido do
  `etc/ols_web_user` (propriedade de root), exceto quando o chamador é root

**Destruição de dados via symlink no `cwd`**
- O `cwd` não era confinado ao home: aceitava `/tmp` e `/var/tmp` (graváveis por
  todos, onde outra conta poderia trocar o arquivo de entrada executado pelo
  app), e seguia symlinks para fora
- Com o `cwd` apontando para um link, `remove --delete-dir` chamava
  `remove_dir_all` sobre o **alvo**, apagando o conteúdo de um diretório que o
  app nunca possuiu — reproduzido com perda de arquivo real antes da correção
- `add` passa a resolver o caminho (com symlinks de todos os ancestrais) e a
  exigir que fique dentro do home; `remove --delete-dir` recusa apagar através
  de link (`cwd_is_symlink`) e revalida o confinamento, cobrindo também apps
  registrados antes desta versão

**`HOME` era definido pelo chamador**
- A validação de confinamento lia `HOME` do ambiente, que vem de quem invoca —
  apontá-lo para outro lugar anularia a proteção
- `HOME` passa a ser fixado logo após a resolução do usuário, com o valor obtido
  de `getpwnam` (não do ambiente)

**Portas expostas por apps já em execução**
- A proibição de abrir porta de rede só era verificada durante o start, e apenas
  no processo do app. O bloqueio de `listen()` vive no `node-loader`, que cobre
  só o processo principal: um filho iniciado sem ele — ou um app que não seja
  Node — abria qualquer porta, a qualquer momento depois, contornando o proxy
- Novo comando `netguard`: varre os PIDs do **cgroup** do app, onde todo filho
  está, e para quem estiver com bind alcançável de fora. Reação medida em ~1s
  com o timer que o acompanha
- Loopback continua permitido: um app falando consigo mesmo (cache local, IPC
  entre workers) não expõe nada. A distinção lê o endereço de `/proc/net/*` e
  cobre IPv4, IPv6 e v4-mapped (`::ffff:7f00:0001`)

**Runtimes Node.js executados como root sem verificação de posse**
- A detecção roda cada candidato para ler `--version` e é alcançável pelo
  prelúdio root, mas confiava apenas na localização do arquivo. Não bastava: as
  árvores de runtime costumam ficar com o dono de quem as descompactou (o nvm
  preserva o dono do `$NVM_DIR`; um tarball mantém o uid do arquivo), e o
  `npm install -g` escreve nelas com essa conta — um pacote comprometido
  substituía o `node` e ganhava execução como root
- Confirmado em servidor real: os binários estavam `admin:admin` e
  `almalinux:almalinux`, nenhum deles root
- `is_safe_to_execute` passa a exigir que o caminho **resolvido** esteja sob uma
  raiz confiável **e** que o arquivo e cada diretório acima dele sejam do root e
  não graváveis por outros — um pai gravável permite trocar o binário
- Também fecha o caso do symlink: `canonicalize` já era chamado, mas só para
  deduplicar; o alvo resolvido era descartado e o caminho original executado

### Added

**Console: linhas para a entrada padrão do app**
- O comando novo `console <app> -- <linha>` escreve uma linha na entrada
  padrão do app em execução; a resposta sai no log, como o resto da saída. O
  que a linha significa é com o app: o core só recusa o que não cabe numa
  linha (quebra de linha, `\r`, NUL ou mais de 1024 bytes)
- A entrada do app passa a ser um FIFO em `.run/<app>.console`, da conta e
  com modo 0600, criado a cada início sem seguir link. O app o mantém aberto
  para leitura e escrita, então não recebe fim de arquivo quando quem
  escreveu fecha: muito programa encerra ao ler EOF da entrada
- Vale para binários e Node, com e sem isolamento. App já em execução ganha o
  console no próximo início; até lá, `console_unavailable`

**Argumentos para a aplicação**
- `add --arg` (repetível) e o comando novo `set-args <app> [--arg …]`: a
  aplicação recebe os argumentos depois do arquivo de entrada, na ordem. Para
  binário que recebe o socket por argumento, `--listen ${SELYNT_SOCKET}`
- Sem shell: cada item vai como um argumento só direto para o `execve`, então
  `;`, `$(…)` e `>` são texto comum. As referências (`${SELYNT_SOCKET}`,
  `${VAR}` do `.env`) são expandidas pelo core, pelas mesmas regras do `.env`
- Só argumentos da aplicação, depois do arquivo de entrada: flags do Node
  (`--inspect`, `--require`, `--import`) não têm como entrar
- Até 64 argumentos, de até 1024 bytes cada e 8 KiB no total; quebra de
  linha, `\r` e NUL são recusados. Valem no próximo start; a lista aparece no
  `list`

**Última falha de cada app, para a tela alertar**
- Quando um app não subia ou caía, o motivo ia para o log do boot-recover ou
  do netguard, que ninguém lê, e a tela só mostrava "parado"
- Toda falha de start — pela tela ou na recuperação após reinício — e toda
  parada feita pelo netguard grava `.run/<app>.last_error` (código, mensagem,
  origem e hora). O registro é feito em `user_error`/`system_error`, então
  cobre todos os caminhos de falha do start, inclusive os futuros. Start bem
  sucedido, stop pelo usuário e remoção apagam o registro
- `list`, `status` e `admin list` passam a trazer `last_error` e
  `unexpected_stop` (app marcado para rodar e parado: cobre também a queda do
  próprio app, que não passa por erro do painel)

**Recompilação de módulos nativos na troca de versão do Node**
- Novo tipo de job, `rebuild` (`npm rebuild`), para recompilar os módulos
  nativos para o Node em uso. Não é um comando do preset: é consequência da
  troca de versão, e vale o que o admin decidiu para o `install`. Exige o app
  parado, como os outros que mexem em `node_modules`
- Com `--ignore-scripts` ligado o rebuild não recompila nada: é recusado com
  `rebuild_needs_scripts` em vez de terminar "com sucesso" sem efeito
- `scripts` passa a informar `native_packages`, os pacotes que compilam
  código nativo — compilados ou não —, para a tela avisar antes da troca

**Preset global da execução npm**
- O admin do servidor escolhe quais comandos npm o painel oferece (`install`,
  `update`, `ci`, `run`) e se `install`/`update`/`ci` rodam com
  `--ignore-scripts`. Política única para o servidor, em `etc/npm_policy`;
  sem o arquivo, vale o comportamento de antes: tudo liberado, scripts de
  instalação desligados
- `admin npm-policy` lê; `admin save-npm-policy` grava, e só para o admin do
  servidor: o revendedor, que passa nos demais comandos `admin`, é recusado
  com `server_admin_required`. O catálogo é fechado — o arquivo não acrescenta
  comando que o core não conheça
- `run-job` recusa comando desligado com `command_disabled`, e `scripts`
  devolve a política para a tela oferecer só o que está liberado
- Sem o script de instalação, pacote com build nativo (`bcrypt`, `sharp`
  antigo, qualquer `binding.gyp`) instala sem erro e falha só no start, com
  uma mensagem que não explica a causa. Ao fim de `install`/`update`/`ci`, o
  job verifica a árvore instalada e lista em `skipped_builds` os pacotes
  nativos sem nenhum addon `.node` compilado; pacote com binário pronto em
  `prebuilds/` fica de fora
- `skipped_reason` diz de quem é a saída: `ignore_scripts` quando o preset
  bloqueou, `not_approved` quando foi o próprio npm — a partir do 11.17 o
  script de uma dependência só roda se o projeto o aprovar em `allowScripts`
  no `package.json`, e liberar no preset não basta

**Execução de comandos npm pelo painel**
- `run-job` executa `install`, `update`, `ci` e os scripts declarados no
  `package.json`; `job-status` devolve estado e log; `stop-job` interrompe.
  Quem não tem SSH — a regra em hospedagem compartilhada — não conseguia nem
  instalar as dependências da própria aplicação
- Sempre dentro do bubblewrap, vendo apenas o diretório da aplicação: um
  `postinstall` comprometido não alcança o `.env` do app vizinho porque o
  vizinho não existe no namespace. Verificado no servidor com um script hostil,
  que recebeu `No such file or directory` ao tentar ler
- Desprendido da requisição: um `install` grande passa do timeout do CGI, e
  prender a resposta a ele faria a página perder a execução no meio. O comando
  segue em sessão própria e o estado fica em `.run/`, que é do root com sticky
  bit — a conta lê o próprio job, não o reescreve
- `--ignore-scripts` em `install`/`update`/`ci`, não em `npm run`: o hook de uma
  dependência transitiva é código que o cliente nunca leu; o script dele é o que
  ele está pedindo para executar
- `install`/`update`/`ci` exigem a aplicação parada — reescrever `node_modules`
  sob um processo que lê dela a quebra sem erro claro. Um job por aplicação, e
  timeout de 15 minutos para o comando travado não ficar para sempre
- `stop-job` manda `SIGINT` ao grupo de processos, o mesmo do Ctrl+C: o npm
  encerra sem deixar `node_modules` pela metade, e o `SIGKILL` só vem depois de
  cinco segundos

**Estado das dependências, sem executar npm**
- `dependency_state` decide entre cinco situações — nada declarado, não
  instaladas, instalação incompleta, `package.json` mudou, tudo certo —
  comparando `package.json`, `package-lock.json` e o disco
- Não usa `npm ls` de propósito: ele exige o npm no `PATH`, que sob o CGI do
  painel não traz `/usr/local/bin`, e custa meio segundo contra os 35ms da
  leitura de arquivo. Também não resolve semver — se `^2.1.3` está satisfeito é
  o npm quem decide, e adivinhar aqui daria respostas confiantes e erradas

**`scripts`, para o painel saber o que a aplicação declara**
- Só os nomes, nunca o corpo: corpo de script é shell escrito pelo cliente, e o
  painel não tem por que renderizar isso
- Os nomes passam por filtro porque é aqui que um nome deixa de ser dado e vira
  parte de uma linha de comando: nada que comece com `-`, sem espaço, aspas ou
  separador

**`set-entry`, para trocar o arquivo de entrada**
- O `entry` era decidido na criação e ficava assim para sempre. Quem migrou de
  `index.js` para `app.mjs`, ou de JavaScript para TypeScript, só resolvia
  apagando a aplicação e criando outra
- A recusa acontece **antes** da gravação: o prelúdio escreve o `.app` como
  root, e validar só depois deixaria a aplicação apontando para um arquivo
  inexistente

**`package.json` criado junto com a aplicação Node**
- Roda o `npm init` de verdade, e o resultado dele é o que fica — o painel não
  escolhe entre CommonJS e ESM, nem entre JavaScript e TypeScript
- Dois ajustes, com o próprio npm: sai o `scripts.test`, que só existe para
  falhar, e `main` aponta para a entrada real, que o `npm init` não tem como
  saber

**O bubblewrap passa a ser distribuído pelo release**
- Compilado estático a partir do commit `1b80120e` (v0.11.2), fixado por **SHA**
  e não por tag, que pode ser reapontada. O workflow confere o SHA após o
  checkout, a versão no `meson.build`, e recusa binário que não seja estático
- A distribuição entrega versões antigas — o AlmaLinux 9 traz 0.6.3 — e o
  comportamento do sandbox precisa ser o mesmo em todo servidor

**O diagnóstico reporta o isolamento**
- Binário ausente e namespaces desligados no kernel são causas diferentes, que o
  admin resolve de formas diferentes. Reporta também a versão instalada

**Documentos de contribuição**
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `AI-POLICY.md`, templates de issue e
  de pull request. O guia descreve o modelo de privilégio do `plan.rs`, que toda
  mudança precisa respeitar, e o template de PR pergunta explicitamente se a
  mudança amplia o que roda como root
- O uso de IA é permitido e não sofre preconceito; quem contribui responde pelo
  que envia, e não se atribui co-autoria a um assistente

**Isolamento entre aplicações da mesma conta**
- Novo `set-isolated --isolated true|false` (conta) e
  `admin save-default-isolated` (padrão do servidor). Ligado, cada app roda em
  namespaces de mount e PID próprios: os vizinhos não existem para ele — nem os
  arquivos, nem os processos, nem os sockets
- Vale para a **conta inteira**, não app a app. Um namespace confina o que o
  processo de dentro enxerga, mas não muda seu uid: um app não isolado, com a
  visão normal do host, ainda leria os arquivos de um isolado e mataria seus
  processos. Isolar um só protegeria os outros dele, não ele dos outros
- Sem criar usuário de sistema por app: o app segue rodando como a conta, e o
  proxy o alcança pela mesma ACL POSIX de sempre
- Requer `bubblewrap` e namespaces de usuário habilitados; onde não houver, o
  app roda compartilhado em vez de falhar ao iniciar

**Detecção de runtimes em `/usr/local/lib/nodejs`**
- Onde o tarball oficial é convencionalmente descompactado. Antes só era
  alcançado pelo symlink `/usr/local/bin/node`, então uma segunda versão
  instalada ali ao lado da primeira ficava invisível

**Comando `status-isolated`** — reporta o modo da conta e quais apps ainda rodam
com o modo anterior, para a interface poder avisar quais precisam reiniciar.

**Limites de memória sob demanda**
- Cada conta ganha uma slice systemd (`selynt-<user>.slice`) com o `MemoryMax`
  do DirectAdmin: é o teto que o kernel impõe sobre todos os apps juntos, e
  nenhum app consegue furá-lo
- Dentro dela, cada app recebe `MemoryMin` (garantia contra reclaim, nunca
  abaixo de 48 MB — o que um Node precisa para iniciar), `MemoryHigh` (throttle)
  e `MemoryMax` (parada dura). Os máximos individuais somam mais que a slice de
  propósito: é esse overcommit que torna o consumo elástico
- Um app sozinho alcança 80% do pool; quando outro sobe e há disputa real, o
  kernel pressiona quem passou da cota e a memória volta a circular. O modelo
  anterior dividia o teto em partes iguais e fixas, reservando memória que
  ninguém usava — com 1 GB e dois apps, cada um ficava preso a 307 MB
- `set-memory-max` passa a apenas *reduzir*: o valor escolhido vira teto rígido
  daquele app e é aplicado a quente, sem reiniciar
- Parar, remover ou iniciar um app redistribui as garantias dos demais na hora
- Sem `MemoryMax` na conta, nenhuma propriedade é aplicada — comportamento
  anterior preservado

**`stats <app>` — uso de CPU e memória por aplicação**
- Lê o cgroup do escopo systemd criado pelo `start`, então os números são do app
  inteiro (processos filhos incluídos), não estimativa por PID
- A memória reportada é `anon` (páginas do próprio app), não `memory.current`:
  este último inclui o page cache, que o kernel descarta sob pressão e que
  oscila a cada leitura de disco
- Os limites vêm do `user.conf` do DirectAdmin (`MemoryMax`, `CPUQuota`), que é
  onde o DA já os configura; sem limite definido, a memória total da máquina
  serve de referência para a porcentagem
- A leitura dos limites acontece no prelude root: `data/users/` é `diradmin` e
  `0700`, e depois do drop de privilégio retornaria vazio silenciosamente
- CPU é contador acumulado — o valor bruto é devolvido e quem chama amostra duas
  vezes, evitando que o CGI bloqueie a cada requisição
- `admin list` passa a trazer `memory` e `cpu_usec` de cada app na mesma
  varredura, para a visão geral do admin não precisar de uma chamada por app

**Suíte de testes (`cargo test`)**
- Primeira cobertura automatizada do projeto: 12 testes sobre a validação de
  caminhos, incluindo cada vetor confirmado como explorável
- Cobre cwd dentro/fora do home, `..` escapando e `..` que permanece dentro,
  symlink apontando para fora (como folha e como ancestral no meio do caminho),
  symlink que fica dentro, cwd relativo, e `/home/user2` não passando por
  compartilhar prefixo textual com `/home/user`
- `validate_cwd_within_home` foi dividida em `check_cwd_within_home` (decisão
  pura, testável) e o invólucro que encerra o processo

**`set-node-version` (#3)**
- Permite trocar o runtime Node.js de um app já registrado sem recriá-lo
- A resposta traz `restart_required: true` quando o app está em execução
- Valores de metadados (`cwd`, `domain`, `subdomain`, `node_version`) passam a rejeitar quebras de linha e bytes nulos, que forjariam chaves no arquivo `.app`

---

### Fixed

**Log sobrescrito a cada início e escondido com o app parado**
- Cada início truncava o log, e a saída da execução anterior se perdia. Ela
  passa a ser guardada ao lado, pela data (`<app>.out.<AAAAmmdd-HHMMSS>.log`),
  as últimas 7 de cada fluxo; arquivo acima de 50 MB é cortado nas últimas
  linhas antes de ser guardado
- `logs` respondia vazio sempre que o app não estava rodando, justo quando a
  saída diz por que ele parou. Passa a devolver a última execução, com
  `running` para o painel marcar as linhas como passadas
- O log novo nascia do root quando o arquivo não existia; passa a ser da conta
- Um app que ficava dias no ar fazia o log crescer sem limite, porque o corte
  só acontecia no início. A varredura de 5s (`sync-proxy`) passa a cortar o log
  de um app em execução acima de 10 MB: copia para o arquivo datado e esvazia o
  original, onde o app segue escrevendo. O trabalho roda num processo que é a
  conta, sem root, porque a pasta é dela

**`${VAR}` no `.env` chegava ao app ao pé da letra**
- `API_SOCKET=${SELYNT_SOCKET}` dava ao app a string `${SELYNT_SOCKET}`, que
  ele usava como caminho relativo — e criava um socket com esse nome na pasta
  da aplicação. O leitor só cortava a linha no primeiro `=`
- O `.env` passa a ser lido como as bibliotecas `dotenv` o leem: comentários,
  `export`, aspas simples (literal) e duplas (com escapes), e `${VAR}`,
  `$VAR` e `${VAR:-padrão}`. As referências enxergam só o que veio antes no
  arquivo e as variáveis do painel, nunca o ambiente de quem chamou o painel
- `SELYNT_SOCKET` e `SELYNT_HOST` passam a valer sempre: redefinidos no
  `.env`, faziam o app escutar onde o proxy não procura

**Sockets do DirectAdmin e do servidor web alcançáveis de dentro do sandbox**
- O sandbox monta `/usr` inteiro, e com ele vinham `/usr/local/directadmin` e
  `/usr/local/lsws*`, com o socket interno do DA e o `cgid` do LiteSpeed: o
  app isolado se conectava a eles, por fora da recusa fixa de sockets
- Os diretórios desses serviços passam a aparecer vazios no sandbox, só com a
  `lib/` do plugin. Cobrir só o socket não bastava: a cobertura fica presa ao
  arquivo e cai quando o serviço reinicia e o recria
- Qualquer outro socket em escuta sob um caminho de sistema montado, que não
  seja permitido, é coberto com `/dev/null`, e o `connect()` é recusado. Vale
  também para os jobs npm

**Um app podia mascarar quem atende um socket**
- `/proc/net/unix` traz o caminho como cada processo o vê: um app que abrisse,
  dentro do sandbox, um socket com o caminho de um serviço do sistema aparecia
  no lugar dele, e a checagem de "atendido por root" lia o uid do app. Com o
  mesmo caminho repetido, passa a valer o menor uid

**App isolado não alcançava os sockets de serviço, como o do banco de dados**
- O sandbox só montava `/usr`, `/bin`, `/sbin`, `/lib*` e `/etc`, então
  nenhum socket existia lá dentro: conectar ao MariaDB por
  `/var/lib/mysql/mysql.sock` falhava com "arquivo não encontrado", e o Redis
  que o DirectAdmin dá a cada conta (`~/.redis/redis.sock`) também sumia. Vale
  para o app e para os jobs npm
- Os sockets entram só leitura (o que não impede `connect()`), por três
  origens:
  - **por conta, automático**: socket na home da conta, com arquivo e
    processo da própria conta, fora dos diretórios dos apps. Cobre o que o DA
    entrega por conta hoje e o que ele passar a entregar
  - **global**: os bancos de dados — os caminhos conhecidos de
    MariaDB/MySQL/PostgreSQL e o socket que o `my.cnf` do DA declara — e o que
    o admin acrescentar
  - **recusa fixa**, que vale até contra o admin: socket atendido por processo
    root (systemd, dbus, DA, servidor web, docker) e uma lista de serviços que
    não são para clientes (dovecot, rspamd, os sockets do painel). A adição
    manual verifica quem atende o socket e recusa, sem gravar nada; a
    checagem se repete a cada início do app
- Novos comandos `admin sockets` (todos os sockets do servidor, classificados,
  com o motivo de cada recusa), `socket-allow`, `socket-deny` e
  `socket-reset`. Só o admin do servidor; revendedor não
- O app acompanha o serviço: se o banco reinicia, ou só sobe depois do app, o
  socket volta a funcionar em segundos, sem reiniciar o app. Montar o arquivo
  o prenderia ao socket antigo, então o sandbox recebe um diretório por conta
  (`/run/selynt-sockets/<uid>`), onde o root mantém montado o socket atual; o
  `sync-proxy`, que já roda a cada 5s, o atualiza. Quem atende o socket é
  conferido de novo a cada troca, e `socket-deny` passa a valer também para os
  apps no ar
- O app precisa tentar de novo: a conexão feita enquanto o serviço está fora
  continua falhando

**App que dependia do banco ficava fora do ar após reiniciar o servidor**
- A recuperação dos apps não esperava o banco e tentava cada app uma vez só. O
  serviço passa a vir depois do MySQL/MariaDB, PostgreSQL e Redis, e o app que
  não subir é tentado de novo após 10, 30 e 60 segundos

**App rápido era dado como travado ao iniciar**
- O app é lançado no prelúdio root, e o start segue depois, em outro passo.
  Esse passo apagava o socket "anterior" — mas o prelúdio já tinha feito
  isso, e o que estava ali era o socket que o app acabara de criar. Um app
  que sobe em décimos de segundo perdia o socket e o painel esperava um que
  não voltava: `socket_stuck` sem o app estar travado. O socket só é apagado
  quando o app ainda não foi lançado

**Processo zumbi contado como vivo**
- `is_process_alive` só conferia se `/proc/<pid>` existia, e um processo que
  já morreu mas não foi recolhido (zumbi) ainda tem essa pasta. Um app que
  encerrava logo ao iniciar era dado como "travado" (`socket_stuck`), com o
  motivo errado. Zumbi passa a contar como morto, e o motivo sai
  `process_exited`

**App isolado ficava órfão e não subia mais**
- Durante o start, o "andamento" do app era medido pelo pid acompanhado, que
  com isolamento é o do bubblewrap — só espera o filho, e CPU e memória dele
  não mudam. Todo app isolado que levasse mais de ~10s para criar o socket
  era dado como travado, como aconteceu num boot com o servidor carregado
- Ao desistir, o painel matava só esse pid; o bubblewrap não repassa sinal, e
  o app ficava vivo, órfão, com o scope ocupado. O painel o via parado, cada
  start seguinte apagava o socket do órfão e falhava ao criar o scope — o
  site ficava fora do ar sem saída pelo painel
- O andamento passa a ser medido no scope inteiro (CPU e memória do cgroup);
  desistir encerra todos os processos do scope; e o start encerra processos
  que tenham sobrado no scope de um app dado como parado antes de subi-lo

**Netguard derrubava aplicação que só usa UDP como cliente**
- Pelo `/proc` não se distingue um serviço UDP (o app escolheu o endereço com
  `bind()`) de um cliente (o kernel deu porta efêmera no primeiro envio): os
  dois aparecem como `0.0.0.0:porta` sem conexão. A regra "todo UDP conta"
  derrubava clientes — um app que consulta outros servidores por UDP caía a
  cada varredura que coincidisse com o socket aberto
- A recusa passa para o kernel: um programa BPF de cgroup (`bind4`/`bind6`)
  preso ao `selynt.slice` recusa com `EPERM` todo `bind()` de aplicação em
  endereço não-loopback com porta fixa. Loopback e porta 0 (o kernel escolhe,
  como fazem o resolvedor da musl e o `dgram` do Node) passam; socket Unix não
  passa pelo gancho. Vale também para TCP, e fecha a janela de até 15s em que
  um serviço ficava exposto antes da varredura
- O programa é preso antes de cada processo de aplicação nascer (o slice é
  implícito e pode sumir quando fica vazio), de novo no `boot-recover` e no
  `setup`, e solto no `teardown`. Modo exclusivo: prender de novo substitui
- Com o gancho ativo, o netguard deixa de contar UDP e fica com o caso que o
  gancho não vê, `listen()` TCP sem `bind()`. Sem ele, volta à regra antiga e
  o diagnóstico acusa `bindguard_missing`

**Caminho do socket podia passar do limite do kernel, em silêncio**
- O socket ficava em `.sockets/<app>/<domínio>`: com nome de até 64 e domínio
  de até 253 caracteres, o caminho passava dos 107 bytes que cabem num
  `sockaddr_un`. O app subia, não conseguia escutar, e o proxy respondia 503 —
  sem nenhum erro dizendo por quê
- Passa a ser `.sockets/<id>/app.sock`, com `<id>` de 16 caracteres hex (hash
  FNV-1a do nome): o caminho tem tamanho constante e nada de tamanho variável
  entra nele além do diretório da conta. O mesmo layout com e sem isolamento
- O `add` recusa um nome cujo `<id>` coincida com o de outro app da conta
  (`socket_id_collision`), e o start recusa caminho que não caiba
  (`socket_path_too_long`) em vez de deixar o app sem escutar
- Apps no ar mantêm o caminho com que subiram até o próximo restart. O `stop`
  passa a apagar também a pasta do socket do app, se ficar vazia — antes ela
  ficava para trás a cada troca de layout

**Handler do proxy definido duas vezes**
- O template `CUSTOM.7` definia em cada vhost um handler com o mesmo nome do
  que o `sync-proxy` gera, mas com caminho montado do domínio — que, com
  isolamento, nem existia. Nunca era o que valia, e definia handler até para
  domínio sem app. Sai: o `setup` remove o bloco do painel do `CUSTOM.7`, e o
  handler passa a existir só no arquivo do `sync-proxy`, a partir do caminho
  real. O diagnóstico avisa `templates_legacy` enquanto o resto não sair

**Aplicação TypeScript subia num Node que não a executa**
- O Node só remove tipos sem flag a partir do 22.18.0 e do 23.6.0. Com uma
  entrada `.ts`/`.mts`/`.cts` num Node anterior, o app subia e morria com
  `ERR_UNKNOWN_FILE_EXTENSION`, e o painel só via "não ficou pronto"
- O start recusa antes de o processo nascer, com `typescript_unsupported`
  dizendo a versão e o que fazer. A versão vem de `etc/node_versions`, sem
  executar o runtime; versão desconhecida não bloqueia

**Instalação tirava a permissão de execução do bubblewrap**
- O `setup` aplica a cada arquivo do plugin o modo que `expected_mode` dita, e
  a regra não conhecia `bin/`: o `bwrap` distribuído com o plugin saía 644.
  Na instalação seguinte o sandbox deixaria de funcionar, e com ele todo app
  isolado e todo comando npm. O diagnóstico já acusava a divergência como
  `permissions_bad`; o errado era a regra. `bin/` passa a ser 755

**Aplicações respondiam 503 depois de uma atualização do `CustomBuild`**
- Os handlers do proxy eram lidos por uma linha `include` acrescentada ao
  `httpd_config.conf`, arquivo que o `DirectAdmin` regenera. Uma atualização do
  OpenLiteSpeed pelo `CustomBuild` reescreveu o arquivo, a linha sumiu, e toda
  aplicação passou a responder 503 mesmo rodando — até alguém rodar `setup`
- Os handlers passam a ficar em `conf.d/selynt_extprocessors.conf`, diretório
  que o próprio template do `DirectAdmin` inclui para configuração local e que
  o `CustomBuild` não reescreve. Nenhuma linha em arquivo alheio é necessária
- Se o arquivo sumir mesmo assim, o `sync-proxy` (a cada 5s) o recria. Servidor
  que recebe só o binário novo migra sozinho: o include antigo e o arquivo
  antigo saem no primeiro sync. Layouts sem `conf.d/` mantêm o include

**Visão do admin mostrava como RUNNING aplicação já morta**
- `admin_get_status` conferia apenas se o pid estava vivo. Com a aplicação
  morta, o número passa a outro processo, e a visão geral do admin mostrava
  RUNNING enquanto a própria conta via STOPPED
- Passa a fazer a mesma verificação anti-reuso do status da conta: dono do
  processo e instante de início gravados no start

**Glob de runtimes nunca casava com `/opt/alt/alt-nodejs*`**
- `glob_paths` aceitava `*` apenas ocupando um componente inteiro do caminho,
  então o padrão do CloudLinux — onde o `*` fica no meio do nome — não casava
  com nada. O suporte estava quebrado em silêncio
- O `*` passa a casar dentro de um componente, com literais dos dois lados

**Logs de aplicação ficavam do root**
- `init_app_logs_dir` fazia `chown` apenas do diretório; os arquivos, criados no
  prelúdio root, ficavam `root:apache` e o app não conseguia reabri-los —
  `restart` falhava com `log_open_failed`
- Agora faz `chown` dos arquivos, e roda também no `Restart` (antes só no
  `Start`, que era o único a chegar nesse caminho)

**Apps sandboxed deixavam processo órfão ao parar**
- O `bwrap` não repassa sinais ao filho, e o pid que o painel rastreia é o dele:
  o `SIGTERM` parava o wrapper e deixava o processo real vivo, segurando o
  socket
- `stop_internal` passa a sinalizar toda a árvore de descendentes

**Socket perdido ao alternar o modo de isolamento**
- O caminho do socket muda entre os modos, mas um app em execução mantém o que
  recebeu ao iniciar; parar o app procurava no lugar errado e deixava o arquivo
  para trás
- O `.meta` passa a registrar o socket real, e é ele que orienta a limpeza

**`--isolated` não podia ser desligado**
- A flag era booleana pura, então `--isolated false` era recusado pelo parser e
  não havia como voltar ao modo compartilhado pela linha de comando

**Apps morriam junto com o processo que os iniciou**
- Um app herdava o cgroup de quem o executou — o processo CGI do painel, ou a
  unidade `oneshot` de recuperação no boot. Quando esse cgroup era encerrado, o
  systemd levava o app junto: no boot ele subia e morria no mesmo instante, e um
  app iniciado por sessão de login ficava à mercê de `KillUserProcesses`
- `start` passa a registrar cada app em um escopo systemd próprio
  (`selynt-<user>-<app>.scope`), tornando-o independente do processo pai
- O escopo é criado no prelude, como root: registrar unidade transiente exige o
  barramento do sistema, e um chamador sem privilégio recebe "Interactive
  authentication required". O rebaixamento passa a ser feito pelo systemd via
  `--uid`/`--gid`, com o mesmo uid/gid que `drop_privileges` aplicaria
- `--collect` remove a unidade ao término, para que um app que caia não deixe
  unidade em estado de falha bloqueando o próximo start com o mesmo nome
- Onde não há systemd, o comportamento anterior é mantido

**Sequências ANSI tornavam os logs ilegíveis no painel**
- Bibliotecas de log costumam colorir incondicionalmente (o
  `tracing-subscriber` do Rust habilita `ansi` por padrão e *não* testa se há
  terminal), então os escapes são gravados no arquivo e aparecem como `[2m`,
  `[0m` no visualizador HTML do painel
- `cmd_logs` passa a remover ANSI (formas CSI, OSC e de dois bytes) de cada
  linha; o arquivo de log em si permanece intacto

**`remove` apagava o `.env` mesmo sem `--delete-dir` (#3)**
- Com o diretório preservado, apenas os logs do app são removidos; `.env` e demais arquivos do usuário permanecem intactos

**Aplicação sem versão fixada não iniciava pelo painel**
- O comando era `node`, resolvido pelo `PATH` de quem invocou. Da linha de
  comando funcionava; do CGI do DirectAdmin não, porque ali o `PATH` não traz
  `/usr/local/bin`
- O sintoma aparecia longe da causa: ao trocar o isolamento, a aplicação era
  parada e não voltava, e o painel dizia apenas `failed` — o erro real
  (`bwrap: execvp node: No such file or directory`) ficava no log da aplicação
- `default_node_path` resolve entre os caminhos que a detecção já conhece, e a
  falha do religamento passa a registrar a mensagem do filho

**Mudar a cota de memória fazia a aplicação sumir do painel**
- `apply_memory_max` tinha a própria escrita do `.app`: gravava 0600 e passava
  o arquivo para a conta. Mas `load_app_meta` recusa `.app` que não seja do
  root — é o que impede uma aplicação de forjar o arquivo que diz o que
  executar
- A aplicação desaparecia da listagem enquanto o processo seguia rodando, sem
  nada ligando uma coisa à outra
- Passa a usar `appfile::write_as_root`, como as demais escritas; um teste
  recusa qualquer volta atrás

**Handlers existiam em disco e o servidor web nunca os lia**
- Sem `include selynt_extprocessors.conf` no `httpd_config.conf`, toda
  aplicação responde 503 parecendo saudável: processo no ar, socket aceitando,
  marcador no lugar. O desinstalador removia a linha e nada a escrevia de volta
- O `setup` repõe a linha *depois* do `rewrite_confs`, porque o DirectAdmin
  regenera o `httpd_config.conf` e leva a linha junto
- O diagnóstico não olhava para isso e relatava 12 de 12 com o painel fora do
  ar; agora falha explicando o que fazer

**Páginas do painel ficavam sem permissão de execução**
- A regra de permissão olhava a extensão `.html`, e as páginas deixaram de ter
  extensão; ficavam 644, e o DirectAdmin não serve o que não pode executar
- O modo passa a ser decidido pelo diretório: tudo em `user/`, `admin/` e
  `reseller/` é script que o DA executa, e vai a 755

### Changed

**Dependências sem uso e lint do Rust 1.100**
- Saem `serde` e `thiserror`, que não eram usadas (o compilador confirma); e
  `.map(..).unwrap_or_default()` vira `.map_or_default(..)`, que o clippy do
  Rust 1.100 passou a exigir

**Sonda de deploy em Rust (`cargo xtask sonda`)**
- `tools/sonda.sh` dependia de `python3` embutido para ler JSON e citava um
  `tools/mapa.py` que não existe. Sai, junto com o README dele
- A sonda passa a ser o crate `xtask`: `cargo xtask sonda <host>` compila a si
  mesma como binário musl, roda no servidor e apaga a cópia. Do lado do
  servidor não é preciso nada além dela
- Mais estrita: cobra o contrato inteiro (uma linha de JSON no stdout, nada no
  stderr, `ok` coerente com o código de saída, tipo de cada campo), o `error`
  e o código de saída de cada recusa, dono e modo do binário e de `etc/`,
  `fail` do diagnóstico como falha, a concordância entre a visão do admin e a
  da conta, e — com `--binario` — que o binário instalado é o compilado
- O clippy do CI passa a cobrir o workspace, xtask incluso

**Isolamento ligado por padrão**
- Estava desligado por uma razão que deixou de existir: o bubblewrap vinha da
  distribuição e podia não estar lá, então ligar por padrão teria recusado
  iniciar aplicações em servidores sem o pacote
- Desligado significava que ninguém pagava nada pelo isolamento e ninguém tinha
  nenhum: uma aplicação ler o `.env` da vizinha era a norma. A escolha do admin
  continua valendo, e servidores que já gravaram a preferência não mudam

**O sandbox usa o bubblewrap do painel, sem cair para o do sistema**
- Cair para a versão da distribuição trocaria o comportamento do sandbox sem
  ninguém perceber, incluindo versões anteriores a correções que a nossa já tem
- E recusa executar quando o binário falta, em vez de rodar sem confinamento: um
  pacote de terceiros fora do sandbox por causa de arquivo ausente é exatamente
  o que ele existe para evitar

**Runtimes reunidos em `Runtime`**
- O comportamento que varia por ambiente era decidido por comparações
  `app_type == "node"` espalhadas por `manage`, `start` e `main`. Um runtime
  novo exigia encontrar cada uma delas, e a esquecida falhava em execução
- Agora tudo o que difere (`is_interpreted`, `scaffolds_entry`,
  `requires_executable_entry`, `command_display`) pende do enum, e uma variante
  nova faz o compilador apontar cada decisão pendente

**Actions do GitHub fixadas por SHA**
- Uma tag é móvel: quem controla o repositório da action pode reapontar `@v7`
  para outro commit, e o workflow roda o que vier — com o token do repositório
  em mãos. O `rust.yml` já fazia assim; os demais não
- O token deixa de nascer com poder de escrita: `release.yml` declarava
  `contents: write` no topo, valendo para todos os jobs, e a permissão desce
  para o job que publica
- O `checks: write` do job de auditoria fica: a `rustsec/audit-check` documenta
  essa permissão como necessária, e o Scorecard não distingue esse caso

**Labels do repositório sincronizados por workflow**
- O `labels.yml` existia e nada o aplicava. O labeler também aplicava `docs`,
  que não estava definido ali, então o GitHub criava o label sozinho, sem cor
  nem descrição

**Tipo de aplicação `rust` renomeado para `binary`**
- O painel oferecia "Binário Rust" e gravava `rust`, mas o core nunca olhou a
  linguagem: ele executa o arquivo de entrada, e qualquer coisa que produza um
  executável serve. O nome prometia uma restrição que não existe
- Passa a ser `binary` no metadado e "Binário executável" na interface. O
  identificador antigo não é aceito, para não deixar o painel gravando um nome
  e lendo outro; nenhuma aplicação em produção usava `rust`

**Versões do Node listadas da mais nova para a mais antiga**
- A ordem era a da varredura — caminhos fixos primeiro, depois cada glob na
  ordem que o diretório devolvesse. No servidor saía v25, v20, v22, v24, sem
  lógica visível para quem precisa escolher

## [1.1.0] — 2026-03-29

### Added

**Adaptive readiness detection for Unix sockets**
- Replaced fixed timeouts with progress detection via `/proc/{pid}/stat` (CPU ticks) and `/proc/{pid}/status` (VmRSS)
- Process is terminated only when it shows no CPU or RSS delta over 4 consecutive checks of 2.5s (10s of confirmed inactivity) — `socket_stuck` error
- Absolute ceiling of 120s kept as a safety fallback
- New helpers in `proc.rs`: `read_proc_cpu_ticks`, `read_proc_rss_kb`, `ProcessSnapshot`, `read_proc_snapshot`

---

## [1.0.0] — 2026-03-24

Initial production release.

### Added

**CLI and commands**
- Subcommands: `list`, `status`, `start`, `stop`, `restart`, `add`, `remove`, `logs`, `domains`
- `admin` group: `version`, `list`, `detect-nodes`, `save-node-versions`
- Global `--debug` flag — adds `_debug` to the JSON output
- `SELYNT_DEBUG=1` environment variable — enables diagnostic logs on stderr

**Process management**
- Support for multiple app types with type-specific behavior in `start` and `add`
- Processes spawned with `setsid()` via `pre_exec` — each app becomes the leader of a new session
- `stop`: SIGTERM → 200 ms poll → SIGKILL after timeout (default 10s, configurable via `--timeout`)
- `restart`: sequential stop + start
- Unix socket readiness detection: waits for creation and accepts a connection before returning success
- Per-type configurable socket timeout
- Network port blocking: any app opening TCP/UDP is terminated with `network_port_forbidden`
- Detection of installed runtimes via `admin detect-nodes` with support for fixed paths, NVM, CloudLinux (`opt/alt`) and `NVM_DIR`
- Selected runtimes persisted to `{plugin}/etc/node_versions`

**Security and privilege**
- Setuid root binary; requires `euid=0` at entry
- Privilege drop: `initgroups` + `setgid` + `setuid` + `prctl(PR_SET_NO_NEW_PRIVS)` before executing commands
- Anti PID-reuse: PID validated against `starttime` from `/proc/{pid}/stat`
- Process UID validation via `/proc/{pid}/status`
- Path traversal validation on `name`, `entry` and `host` (`..`, `/`, null bytes)
- Atomic `.app` creation via `create_new` (prevents TOCTOU)
- ACL on Unix socket and proxy marker via `setfacl`; fallback to `chmod` (711/600/604)

**State and logs**
- State dir at `/var/lib/selynt_panel/{user}/` with subdirs `.run/`, `.sockets/`, `.proxy/`
- Atomic state file writes (write `.tmp` + rename)
- Environment variables read from `.env` in the app's cwd at start time
- Automatic log rotation: files larger than 50 MB are truncated keeping the last 5,000 lines
- Log reading via reverse tail in 8 KB chunks (does not load the whole file)

**DirectAdmin integration**
- Reads `domains.list` and `{domain}.subdomains` as root before the privilege drop
- Communicates with the DA daemon over HTTP/1.0 on a Unix socket (`da.rs`)
- Supports `COOKIESTRING`, `HTTP_COOKIE` and `SESSION` for CGI authentication
- `admin list` collects data from all users in `/var/lib/selynt_panel/` as root

---

## Copyright

Copyright © 2026 [NullSablex](https://github.com/NullSablex). Licensed under [GNU AGPL-3.0-or-later](LICENSE).
