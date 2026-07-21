# 🛡️ Network Monitor — End-to-End

Monitor de rede ponta-a-ponta para Linux com interface Qt/KDE, feito para que
**qualquer pessoa** — mesmo quem não entende de redes — consiga ver, em
linguagem simples e com emojis, se está tudo bem ou se alguém está tentando
entrar no computador.

Firewall, placas de rede, VPNs, tráfego, protocolos, pacotes e tentativas de
invasão com IP do atacante (IPv4 e IPv6), GeoIP e data/hora — tudo em um só
lugar.

## Requisitos 🚨

O **Network Monitor** parte do princípio de que você usa openSUSE (ou outra
distribuição Linux com systemd) com ambiente gráfico KDE/Plasma.

Ele foi pensado principalmente para openSUSE Tumbleweed/Leap com KDE, mas pode
funcionar em outras distribuições e ambientes desde que as dependências
estejam instaladas.

Dependências esperadas:

- Linux com `systemd` (journalctl é a fonte dos alertas)
- Python 3.9 ou mais novo
- `firewalld` (o "porteiro" — os bloqueios vêm dele)
- `journalctl` com acesso ao log do kernel
- `ss` (iproute2) para as conexões ativas
- `kdesu` (ou `pkexec`) para pedir a senha de administrador UMA vez ao abrir
- `notify-send` (libnotify) para as notificações integradas ao KDE
- biblioteca `libgthread-2_0-0` (o iniciador instala sozinho se faltar)
- PySide6 e psutil — instalados automaticamente em um ambiente isolado
  (`.venv`) na primeira execução; nada é instalado no Python do sistema

Dependências opcionais (habilitam recursos extras):

- `whois` — análise do dono do IP no duplo clique do alerta
- `zerotier-cli` — detalhes das redes ZeroTier conectadas
- `wg` (wireguard-tools) — detalhes de sessões WireGuard
- conexão com a internet — GeoIP do atacante (bandeira, país, cidade, empresa)

O Network Monitor **não substitui o firewalld**, **não substitui o SELinux**
e **não é um firewall**.

Ele é uma ferramenta visual para **monitorar** a rede de ponta a ponta — quem
bloqueia e protege continua sendo o firewalld e o SELinux.

## Como utilizar❓

Tudo pelo terminal, sem baixar nada em releases: 🚀

```bash
git clone https://github.com/gabrielmf1998/opensuse-network-monitor.git
cd opensuse-network-monitor
bash instalar.sh
monitor-rede
```

O `instalar.sh` cria o comando `monitor-rede` e o atalho **Network Monitor
🛡️** no menu do KDE (sem sudo, nada fora da sua home além do link e do
atalho). Na primeira abertura, o `iniciar.sh` cria o ambiente isolado
(`.venv`), instala PySide6/psutil e, se faltar, instala a `libgthread`
oficial via zypper.

Para atualizar depois, basta:

```bash
cd opensuse-network-monitor
git pull
```

Para desinstalar:

```bash
rm ~/.local/bin/monitor-rede ~/.local/share/applications/network-monitor.desktop
rm -rf opensuse-network-monitor
```

Ao abrir, a senha de administrador é pedida **uma única vez** (janela do KDE,
igual ao Partition Manager). Depois disso, nenhuma senha é pedida durante o
uso — o monitor precisa de acesso de baixo nível para ler o journal do
kernel, o firewalld e todos os processos com conexões abertas.

## Porque foi criado❓

Todo computador conectado à internet recebe tentativas de acesso o tempo
todo — robôs varrem a internet 24 horas por dia procurando portas abertas.
O firewalld bloqueia essas tentativas em silêncio, mas o usuário comum nunca
fica sabendo: os registros ficam escondidos no journal do kernel, em um
formato que só quem é técnico consegue ler.

Foi assim que nasceu o **Network Monitor**.

O projeto foi criado para que qualquer pessoa consiga responder, olhando uma
única tela, perguntas como:

- meu firewall está ligado?
- alguém tentou entrar no meu computador hoje? de onde? qual IP?
- a tentativa veio pela internet, pela rede local ou **pela VPN**?
- quanto estou baixando e enviando agora?
- quais programas estão falando com a internet neste momento?

A ideia não é assustar, nem dizer que toda tentativa bloqueada é um ataque
direcionado. A ideia é mostrar, de forma visual e simples, o que o firewall
já está fazendo por você — e dar ferramentas de investigação para quem
entende de redes ir mais fundo.

## O que ele consegue fazer❓

Logo na tela inicial (🏠 Resumo), o Network Monitor mostra um **veredito em
linguagem simples** com cartões de estado:

* 🟢 **Tudo tranquilo** — firewall de olho, nenhuma ameaça
* 🟡 **Sua rede está protegida** — tentativas da internet foram bloqueadas
* 🔴 **Atenção** — firewall desligado ou muitas tentativas externas

Nas demais abas, ele:

* 🌐 lista todas as placas e interfaces (cabo, Wi-Fi, virtuais) com IPv4,
  IPv6, MAC, bytes e pacotes
* 📊 desenha o tráfego ao vivo (download em verde, upload em laranja), com
  totais, erros e pacotes descartados por interface
* 🧱 mostra o estado do firewalld: zona padrão, zonas ativas, serviços
  permitidos, portas abertas e o LogDenied (com botão para ativar)
* 🔒 detecta VPNs automaticamente: ZeroTier, WireGuard, OpenVPN, Tailscale,
  PPP — com status, IPs e detalhes da rede
* 🔌 lista cada conexão ativa com protocolo, estado, endereços, programa
  responsável e destaque 🟠 para quem fala com a internet
* 🚨 mostra as tentativas de acesso bloqueadas com data/hora, tipo, IP do
  atacante (IPv4/IPv6), **GeoIP** (bandeira, país, cidade e empresa dona do
  IP), protocolo e porta
* 🗓️ permite escolher o período do histórico: 24 horas, 3, 7 ou 30 dias
* 🔍 no duplo clique de um alerta, abre a investigação completa: zona do
  firewall, interface de entrada (avisa se veio **pela VPN**), IP de destino,
  porta de origem do atacante, whois, DNS reverso, histórico do IP e
  comandos prontos para copiar
* 📤 exporta os alertas em CSV (planilha) ou TXT
* 🔔 notifica pelo sistema de notificações do KDE quando novas tentativas
  vindas da internet são bloqueadas — mesmo com a janela fechada
* 🛡️ continua monitorando na bandeja do sistema ao fechar a janela (você
  escolhe: minimizar, sair ou perguntar sempre)
* 🎨 oferece três temas: azul escuro, preto AMOLED e claro verde openSUSE
* 🌐 fala dois idiomas: português (pt_BR) e inglês (en_US)

## O que ele monitora❓

O Network Monitor observa os pontos por onde alguém poderia tentar entrar:

* **firewalld** — cada REJECT/DROP registrado no kernel vira um alerta
  legível, com zona e interface de entrada
* **SSH** — tentativas de login que falharam, com o IP de origem
* **VPNs** — ZeroTier, WireGuard, OpenVPN, Tailscale; os alertas indicam
  quando uma tentativa entrou por uma interface de VPN, não pela internet
* **IPv4 e IPv6** — os dois, sempre; ataques por IPv6 não passam despercebidos
* **conexões ativas** — todo programa com socket aberto, para você conferir
  se reconhece tudo que está falando com a rede

## Como ele verifica❓

O fluxo básico é:

1. o app abre com acesso total (senha pedida uma única vez via kdesu)
2. a cada 2 segundos: interfaces, endereços e taxas de tráfego (psutil)
3. a cada 8 segundos: conexões ativas (`ss`), VPNs e alertas do journal
4. o estado do firewalld é verificado a cada ciclo; os detalhes (zonas,
   serviços, portas), a cada minuto
5. os alertas são extraídos do journal do kernel (bloqueios do firewalld)
   e do journal do sshd (logins que falharam), no período escolhido
6. IPs externos passam por GeoIP em lote (ip-api.com, com cache — cada IP é
   consultado uma única vez, de forma anônima: apenas o IP é enviado)
7. tudo roda em threads separadas — a interface nunca trava

Se novas tentativas vindas da internet aparecem, você recebe uma notificação
nativa do KDE. Se o registro de bloqueios (LogDenied) estiver desligado, o
app avisa e oferece o botão para ligar.

## O que significa cada status❓

* 🟢 **Tudo tranquilo** — o firewall está ligado e não houve tentativas
  vindas da internet no período. Bloqueios de tráfego da própria rede local
  (impressoras, roteador, descobertas de rede) são normais e não pintam o
  veredito de vermelho.

* 🟡 **Sua rede está protegida** — houve tentativas vindas da internet, e
  todas foram **bloqueadas**. Isso é o firewall funcionando. Poucas
  tentativas por dia são o "ruído de fundo" normal da internet.

* 🔴 **Atenção** — ou o firewall está desligado (ligue!), ou houve muitas
  tentativas externas no período. Abra a aba 🚨, ordene por IP e investigue
  com o duplo clique: se o mesmo IP insiste em várias portas, vale bloqueá-lo
  no firewalld (o app mostra o comando pronto — a decisão é sua).

## Exportar e pedir ajuda 🤖

A aba de alertas tem o botão **📤 Exportar (CSV/TXT)**, que gera um relatório
com data/hora, tipo, IP de origem, GeoIP, protocolo, porta, zona do firewall,
interface e origem (internet ou rede local).

A ideia é permitir que você guarde o histórico, abra na planilha, cole em uma
IA ou envie para alguém mais experiente analisar.

No duplo clique de cada alerta também há o botão **📋 Copiar comandos**, com
os comandos prontos de investigação (`ping`, `traceroute`, `whois`,
`journalctl`) e a regra de bloqueio do firewalld para VOCÊ rodar se decidir.

## Por que openSUSE + KDE❓

O openSUSE com KDE entrega um desktop completo com firewalld e journald
integrados de fábrica — exatamente as fontes de dados que o monitor usa. O
KDE fornece a bandeja, as notificações nativas e o kdesu, que permitem ao
monitor se comportar como um aplicativo do sistema, não como um script.

Ele não tenta tirar o controle do usuário. Pelo contrário: mostra o que está
sendo monitorado, de onde vêm os dados (journal, firewalld, ss, psutil), o
que cada alerta significa e deixa qualquer ação de bloqueio nas mãos do
usuário.

O objetivo é simples:

```text
saber o que acontece na sua rede, sem precisar ser especialista
```

## O que o Network Monitor não faz❓

O Network Monitor não promete segurança absoluta.

Ele não garante que:

* nenhum ataque jamais passará (quem bloqueia é o firewalld/SELinux)
* um invasor que já está dentro será detectado automaticamente
* o GeoIP é exato (a precisão é do nível cidade/provedor, não do endereço)
* alertas aparecerão se o LogDenied do firewalld estiver desligado
* tráfego criptografado terá seu conteúdo inspecionado (ele não faz DPI)

O que ele faz é tornar visível — em tempo real e em linguagem simples — o
que o firewall, as interfaces, as VPNs e as conexões do seu computador estão
fazendo, com alertas claros de quem tentou entrar, de onde e quando.

## Filosofia do projeto 🛡️

O Network Monitor foi criado com uma ideia simples:

**a sua rede não precisa ser uma caixa-preta.**

O usuário não deve viver com medo de estar sendo invadido, mas também não
deve depender de fé para acreditar que está protegido.

O Network Monitor tenta ficar no meio termo:

* simples para iniciantes (emojis, veredito em uma frase, ajuda embutida)
* claro para usuários intermediários (tabelas, filtros, exportação)
* útil para quem entende de redes (zonas, interfaces, whois, DNS reverso,
  portas de origem, GeoIP, comandos prontos)
* honesto sobre o que monitora e sobre o que não consegue ver
* transparente: só monitora — nunca bloqueia nada sozinho

Se estiver tudo certo, ele mostra verde.

Se o firewall bloqueou gente de fora, ele mostra amarelo e conta quem foi.

Se algo exige a sua atenção, ele mostra vermelho e explica o que fazer.
