#!/usr/bin/env python3
"""
🛡️ Network Monitor — End-to-End (openSUSE / KDE)
Monitor de rede ponta-a-ponta com interface Qt fácil de entender.
Monitora: firewalld, placas de rede, VPNs (ZeroTier, WireGuard...),
tráfego de entrada/saída, protocolos, pacotes e tentativas de invasão.
Temas: escuro azul, AMOLED preto e claro openSUSE. Idiomas: pt_BR e en_US.
"""

import os
import re
import csv
import pwd
import sys
import json
import urllib.request
import shutil
import socket
import subprocess
import ipaddress
from collections import deque
from datetime import datetime

import psutil

# O PySide6 precisa da libgthread-2.0. Se o sistema não tiver o pacote
# (zypper install libgthread-2_0-0), usamos uma cópia local carregada via
# ctypes — assim NÃO poluímos o LD_LIBRARY_PATH dos comandos que rodamos.
import ctypes
try:
    ctypes.CDLL("libgthread-2.0.so.0")
except OSError:
    _local = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          ".venv", "lib-extra", "libgthread-2.0.so.0")
    if os.path.exists(_local):
        ctypes.CDLL(_local)

from PySide6.QtGui import (QColor, QFont, QPainter, QPen, QBrush, QPolygonF,
                           QIcon, QPixmap)
from PySide6.QtCore import Qt, QTimer, QThread, Signal, QObject, QPointF
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QTabWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QFrame, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QTextEdit, QMessageBox, QScrollArea, QGroupBox, QDialog,
    QLineEdit, QFileDialog, QSystemTrayIcon, QMenu, QComboBox, QCheckBox,
    QSplitter,
)

VERSAO = "1.1.0"
APP_TITULO = "🛡️ Network Monitor — End-to-End"
INTERVALO_RAPIDO_MS = 2000    # tráfego, interfaces
INTERVALO_LENTO_MS = 8000     # firewalld, vpn, conexões, alertas

PASTA_APP = os.path.dirname(os.path.abspath(__file__))
CAMINHO_CONFIG = os.path.join(PASTA_APP, "config.json")

CONFIG_PADRAO = {"tema": "escuro", "idioma": "pt_BR", "ao_fechar": "perguntar"}
CONFIG = dict(CONFIG_PADRAO)


def usuario_real():
    """(uid, gid, home) do dono da pasta do projeto — o usuário de verdade,
    mesmo quando o app roda como root via kdesu."""
    st = os.stat(PASTA_APP)
    try:
        home = pwd.getpwuid(st.st_uid).pw_dir
    except KeyError:
        home = os.path.expanduser("~")
    return st.st_uid, st.st_gid, home


def carregar_config():
    global CONFIG
    try:
        with open(CAMINHO_CONFIG, encoding="utf-8") as f:
            CONFIG = {**CONFIG_PADRAO, **json.load(f)}
    except (OSError, ValueError):
        CONFIG = dict(CONFIG_PADRAO)


def salvar_config():
    try:
        with open(CAMINHO_CONFIG, "w", encoding="utf-8") as f:
            json.dump(CONFIG, f, indent=2, ensure_ascii=False)
        if os.geteuid() == 0:
            uid, gid, _ = usuario_real()
            os.chown(CAMINHO_CONFIG, uid, gid)
    except OSError:
        pass


# ------------------------------------------------------------------ idiomas

TRAD_EN = {
    # abas
    "🏠 Resumo": "🏠 Overview",
    "🌐 Placas de Rede": "🌐 Network Interfaces",
    "📊 Tráfego": "📊 Traffic",
    "🧱 Firewall": "🧱 Firewall",
    "🔒 VPNs": "🔒 VPNs",
    "🔌 Conexões": "🔌 Connections",
    "🚨 Alertas de Invasão": "🚨 Intrusion Alerts",
    "❓ Ajuda": "❓ Help",
    # cartões
    "Firewall (firewalld)": "Firewall (firewalld)",
    "Internet": "Internet",
    "VPNs": "VPNs",
    "Placas de rede ativas": "Active network interfaces",
    "Tráfego agora": "Traffic now",
    "Alertas no período": "Alerts in period",
    "⏳ Analisando sua rede...": "⏳ Analyzing your network...",
    "📖 O que isso significa?": "📖 What does this mean?",
    "Este painel mostra a saúde da sua rede em linguagem simples.\n"
    "🟢 Verde = tudo bem   🟡 Amarelo = atenção   🔴 Vermelho = problema.\n"
    "Se alguém tentar entrar no seu computador, o cartão 🚨 Alertas mostra "
    "quantas tentativas foram bloqueadas — clique na aba \"🚨 Alertas de "
    "Invasão\" para ver o IP de quem tentou, a data e a hora.":
        "This panel shows your network's health in plain language.\n"
        "🟢 Green = all good   🟡 Yellow = attention   🔴 Red = problem.\n"
        "If someone tries to break into your computer, the 🚨 Alerts card "
        "shows how many attempts were blocked — open the \"🚨 Intrusion "
        "Alerts\" tab to see the attacker's IP, date and time.",
    # interfaces
    "🌐 Todas as placas e interfaces de rede do computador "
    "(cabo, Wi-Fi, VPNs e virtuais):":
        "🌐 All network cards and interfaces of this computer "
        "(cable, Wi-Fi, VPNs and virtual):",
    "Interface": "Interface", "Status": "Status",
    "Endereço IPv4": "IPv4 address", "Endereço IPv6": "IPv6 address",
    "MAC": "MAC", "⬇️ Recebido": "⬇️ Received", "⬆️ Enviado": "⬆️ Sent",
    "Pacotes ⬇️/⬆️": "Packets ⬇️/⬆️",
    "🟢 Ativa": "🟢 Up", "🔴 Desligada": "🔴 Down",
    # tráfego
    "📊 Tráfego total da rede ao vivo — verde é o que chega "
    "(download), laranja é o que sai (upload):":
        "📊 Live total network traffic — green is incoming (download), "
        "orange is outgoing (upload):",
    "⬇️ Velocidade download": "⬇️ Download speed",
    "⬆️ Velocidade upload": "⬆️ Upload speed",
    "⬇️ Total recebido": "⬇️ Total received",
    "⬆️ Total enviado": "⬆️ Total sent",
    "Erros": "Errors", "Descartados": "Dropped",
    "⏳ Coletando dados de tráfego...": "⏳ Collecting traffic data...",
    "⬇️ Download": "⬇️ Download", "⬆️ Upload": "⬆️ Upload", "pico": "peak",
    # firewall
    "⏳ Verificando o firewalld...": "⏳ Checking firewalld...",
    "🟢 O firewall está LIGADO e protegendo seu computador.":
        "🟢 The firewall is ON and protecting your computer.",
    "🔴 ATENÇÃO: o firewall está DESLIGADO! Seu computador está sem o porteiro.":
        "🔴 WARNING: the firewall is OFF! Your computer has no doorman.",
    "🔎 Ativar registro de bloqueios (recomendado)":
        "🔎 Enable block logging (recommended)",
    "🟢 Ligado": "🟢 On", "🔴 DESLIGADO!": "🔴 OFF!",
    "zona": "zone",
    # vpn
    "🔒 VPNs e túneis detectados automaticamente "
    "(ZeroTier, WireGuard, OpenVPN, Tailscale...):":
        "🔒 VPNs and tunnels detected automatically "
        "(ZeroTier, WireGuard, OpenVPN, Tailscale...):",
    "Tipo": "Type", "Endereços IP": "IP addresses", "Detalhes": "Details",
    "🟢 Conectada": "🟢 Connected", "🔴 Desconectada": "🔴 Disconnected",
    "Nenhuma VPN detectada": "No VPN detected",
    "🟡 Instalada, desconectada": "🟡 Installed, disconnected",
    "🟢 Conectado": "🟢 Connected", "🔴 Sem conexão": "🔴 No connection",
    # conexões
    "Protocolo": "Protocol", "Estado": "State",
    "Endereço local": "Local address", "Endereço remoto": "Remote address",
    "Programa": "Program", "🌍 Externo?": "🌍 External?",
    "🔎 Filtrar conexões... (programa, IP, porta, estado)":
        "🔎 Filter connections... (program, IP, port, state)",
    "🟠 SIM": "🟠 YES", "🏠 não (rede local)": "🏠 no (local network)",
    # alertas
    "📅 Data/Hora": "📅 Date/Time",
    "Tipo de tentativa": "Attempt type",
    "🌍 IP de quem tentou": "🌍 Attacker IP",
    "📍 De onde veio? (GeoIP)": "📍 Where from? (GeoIP)",
    "Porta": "Port", "IPv6?": "IPv6?",
    "Vindo da internet?": "From the internet?",
    "🔎 Filtrar alertas... (digite um IP, país, porta, protocolo ou tipo)":
        "🔎 Filter alerts... (type an IP, country, port, protocol or type)",
    "🔄 Atualizar agora": "🔄 Refresh now",
    "📤 Exportar (CSV/TXT)": "📤 Export (CSV/TXT)",
    "🕐 Últimas 24 horas": "🕐 Last 24 hours",
    "🕒 Últimos 3 dias": "🕒 Last 3 days",
    "📅 Últimos 7 dias": "📅 Last 7 days",
    "🗓️ Últimos 30 dias": "🗓️ Last 30 days",
    "🧱 Bloqueado pelo firewall": "🧱 Blocked by firewall",
    "🔑 Tentativa de login SSH": "🔑 SSH login attempt",
    "6️⃣ sim": "6️⃣ yes", "4️⃣ não": "4️⃣ no",
    "🌍 SIM — internet": "🌍 YES — internet", "🏠 rede local": "🏠 local network",
    "⏳ descobrindo...": "⏳ looking up...",
    "❔ não foi possível descobrir": "❔ could not find out",
    "🟢 Nenhum alerta": "🟢 No alerts",
    "🚨 Tentativas de acesso bloqueadas — {p}.\nCada linha mostra QUEM tentou "
    "(IP, inclusive IPv6), DE ONDE veio, QUANDO e POR ONDE. 💡 Dê DOIS "
    "CLIQUES em um alerta para investigar.":
        "🚨 Blocked access attempts — {p}.\nEach row shows WHO tried (IP, "
        "including IPv6), WHERE it came from, WHEN and THROUGH where. "
        "💡 DOUBLE-CLICK an alert to investigate.",
    "🟢 Nenhuma tentativa de invasão registrada no período escolhido. "
    "Tudo tranquilo!":
        "🟢 No intrusion attempts recorded in the chosen period. All quiet!",
    "⚠️ O registro de bloqueios do firewall está DESLIGADO — a lista acima "
    "pode estar incompleta. Vá na aba 🧱 Firewall e clique em "
    "\"Ativar registro de bloqueios\".":
        "⚠️ Firewall block logging is OFF — the list above may be "
        "incomplete. Open the 🧱 Firewall tab and click "
        "\"Enable block logging\".",
    # veredito
    "🔴 CUIDADO: seu firewall está DESLIGADO — ligue-o na aba 🧱 Firewall!":
        "🔴 CAREFUL: your firewall is OFF — turn it on in the 🧱 Firewall tab!",
    "🔴 ATENÇÃO: {n} tentativas vindas da INTERNET foram bloqueadas no "
    "período — veja a aba 🚨 Alertas!":
        "🔴 WARNING: {n} attempts from the INTERNET were blocked in this "
        "period — check the 🚨 Alerts tab!",
    "🟡 Sua rede está protegida — o firewall bloqueou {n} tentativa(s) "
    "vinda(s) da internet no período.":
        "🟡 Your network is protected — the firewall blocked {n} attempt(s) "
        "coming from the internet in this period.",
    "🟢 Tudo sob controle — só houve bloqueios de tráfego da própria rede "
    "local.":
        "🟢 All under control — only local-network traffic was blocked.",
    "🟢 Tudo tranquilo! Nenhuma ameaça detectada e o firewall está de olho.":
        "🟢 All quiet! No threats detected and the firewall is watching.",
    # bandeja / fechar
    "🪟 Mostrar / Esconder": "🪟 Show / Hide",
    "❌ Sair (parar de monitorar)": "❌ Quit (stop monitoring)",
    "🛡️ Continuo de olho na sua rede!": "🛡️ Still watching your network!",
    "A janela fechou, mas o monitor segue rodando na bandeja. Clique no "
    "escudo para reabrir; para sair use ❌ Sair.":
        "The window closed, but the monitor keeps running in the tray. "
        "Click the shield to reopen; to quit use ❌ Quit.",
    "🚨 Nova tentativa bloqueada!": "🚨 New attempt blocked!",
    "{n} nova(s) tentativa(s) vinda(s) da internet foi(ram) bloqueada(s). "
    "Abra a aba 🚨 Alertas para ver o IP.":
        "{n} new attempt(s) from the internet were blocked. "
        "Open the 🚨 Alerts tab to see the IP.",
    "Fechar o Network Monitor?": "Close Network Monitor?",
    "O que você quer fazer?": "What do you want to do?",
    "🫥 Minimizar para a bandeja": "🫥 Minimize to tray",
    "❌ Sair de vez": "❌ Quit for real",
    "Cancelar": "Cancel",
    "Lembrar minha escolha (dá para mudar no menu ⚙️)":
        "Remember my choice (you can change it in the ⚙️ menu)",
    # menu
    "⚙️ Preferências": "⚙️ Preferences",
    "🎨 Tema": "🎨 Theme",
    "🌐 Idioma / Language": "🌐 Language / Idioma",
    "🚪 Ao fechar a janela": "🚪 When closing the window",
    "❓ Perguntar sempre": "❓ Always ask",
    "🫥 Minimizar para a bandeja (sem perguntar)":
        "🫥 Minimize to tray (don't ask)",
    "❌ Sair (sem perguntar)": "❌ Quit (don't ask)",
    "Reiniciar para aplicar o idioma?": "Restart to apply the language?",
    "O idioma será aplicado ao reiniciar o programa. Reiniciar agora?":
        "The language will be applied after restarting. Restart now?",
    # atualização
    "⬆️ Procurar atualização": "⬆️ Check for updates",
    "⬆️ Atualizar para a {v}": "⬆️ Update to {v}",
    "⬆️ Saiu o Network Monitor {v}": "⬆️ Network Monitor {v} is out",
    "Para instalar: menu ⚙️ Preferências → Atualizar.":
        "To install it: ⚙️ Preferences menu → Update.",
    "✅ Você já tem a última versão, {v}.": "✅ You have the latest version, {v}.",
    "Não deu para procurar atualização:": "Could not check for updates:",
    "Instalar o Network Monitor {v} agora? O programa baixa, "
    "confere, instala e abre de novo.":
        "Install Network Monitor {v} now? The app downloads it, checks it, "
        "installs it and opens again.",
    "A atualização não deu certo:": "The update did not work:",
    "⏳ Atualizando...": "⏳ Updating...",
    # detalhes
    "🔍 Detalhes do alerta — {ip}": "🔍 Alert details — {ip}",
    "⏳ Consultando DNS reverso...": "⏳ Looking up reverse DNS...",
    "⏳ Consultando whois...": "⏳ Querying whois...",
    "📋 Copiar IP": "📋 Copy IP",
    "📋 Copiar comandos": "📋 Copy commands",
    "Fechar": "Close",
    # export
    "Nada para exportar": "Nothing to export",
    "🟢 Não há alertas no período.": "🟢 There are no alerts in this period.",
    "📤 Exportar alertas": "📤 Export alerts",
    "Planilha CSV (*.csv);;Texto simples (*.txt)":
        "CSV spreadsheet (*.csv);;Plain text (*.txt)",
    "Exportado! ✅": "Exported! ✅",
    "{n} alerta(s) salvos em:\n{c}": "{n} alert(s) saved to:\n{c}",
    "Erro ao exportar 😕": "Export error 😕",
    # status
    "🔄 Atualizado às {h}  |  ⬇️ {rx}/s  ⬆️ {tx}/s":
        "🔄 Updated at {h}  |  ⬇️ {rx}/s  ⬆️ {tx}/s",
    "⏳ Iniciando monitoramento...": "⏳ Starting monitoring...",
}


def tr(texto):
    """Traduz um texto para o idioma escolhido (pt_BR é o original)."""
    if CONFIG.get("idioma") == "en_US":
        return TRAD_EN.get(texto, texto)
    return texto


# -------------------------------------------------------------------- temas

TEMAS = {
    "escuro": dict(
        rotulo="🌌 Azul escuro / Dark blue",
        fundo="#141a24", painel="#1b2330", painel_alt="#202a3a",
        borda="#2a3547", texto="#e0e6ed", texto_sec="#9aa5b1",
        destaque_aba="#2a3547", texto_aba_sel="#ffffff",
        botao="#2f6fed", botao_texto="#ffffff", botao_hover="#4a84f0",
        aviso="#ffb74d"),
    "amoled": dict(
        rotulo="🖤 Preto AMOLED / AMOLED black",
        fundo="#000000", painel="#0a0a0a", painel_alt="#121212",
        borda="#2a2a2a", texto="#f2f2f2", texto_sec="#9e9e9e",
        destaque_aba="#1e1e1e", texto_aba_sel="#ffffff",
        botao="#1f6feb", botao_texto="#ffffff", botao_hover="#388bfd",
        aviso="#ffb74d"),
    "claro": dict(
        rotulo="🌿 Claro openSUSE / Light",
        fundo="#eef5e9", painel="#ffffff", painel_alt="#f3f9ee",
        borda="#c6d8bb", texto="#1c2b1c", texto_sec="#5c6f57",
        destaque_aba="#73ba25", texto_aba_sel="#ffffff",
        botao="#73ba25", botao_texto="#ffffff", botao_hover="#86ce35",
        aviso="#b45309"),
}
TEMA = TEMAS["escuro"]


def css_tema(t):
    return f"""
QMainWindow, QWidget {{ background: {t['fundo']}; color: {t['texto']}; font-size: 13px; }}
QTabWidget::pane {{ border: 1px solid {t['borda']}; border-radius: 6px; }}
QTabBar::tab {{ background: {t['painel']}; color: {t['texto_sec']}; padding: 9px 16px;
               border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 2px; }}
QTabBar::tab:selected {{ background: {t['destaque_aba']}; color: {t['texto_aba_sel']}; font-weight: bold; }}
QFrame#cartao {{ background: {t['painel']}; border: 1px solid {t['borda']}; border-radius: 10px;
                padding: 8px; min-height: 110px; }}
QTableWidget {{ background: {t['painel']}; alternate-background-color: {t['painel_alt']};
               gridline-color: {t['borda']}; border: 1px solid {t['borda']}; border-radius: 6px; }}
QHeaderView::section {{ background: {t['destaque_aba']}; color: {t['texto_aba_sel']}; padding: 6px;
                       border: none; font-weight: bold; }}
QTextEdit, QLineEdit, QComboBox {{ background: {t['painel']}; border: 1px solid {t['borda']};
                                   border-radius: 6px; padding: 4px; color: {t['texto']}; }}
QComboBox QAbstractItemView {{ background: {t['painel']}; color: {t['texto']}; }}
QPushButton {{ background: {t['botao']}; color: {t['botao_texto']}; border: none; border-radius: 6px;
              padding: 9px 14px; font-weight: bold; }}
QPushButton:hover {{ background: {t['botao_hover']}; }}
QGroupBox {{ border: 1px solid {t['borda']}; border-radius: 8px; margin-top: 10px;
            padding-top: 16px; font-weight: bold; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; }}
QScrollArea {{ border: none; }}
QLabel {{ background: transparent; }}
QMenuBar {{ background: {t['painel']}; color: {t['texto']}; }}
QMenuBar::item:selected {{ background: {t['botao']}; color: {t['botao_texto']}; }}
QMenu {{ background: {t['painel']}; color: {t['texto']}; border: 1px solid {t['borda']}; }}
QMenu::item:selected {{ background: {t['botao']}; color: {t['botao_texto']}; }}
QStatusBar {{ background: {t['painel']}; color: {t['texto_sec']}; }}
"""


# ---------------------------------------------------------------- utilidades

def rodar(cmd, timeout=6):
    """Roda um comando e devolve (ok, saida)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return False, str(e)


def humano(n_bytes):
    """Converte bytes para texto amigável."""
    n = float(n_bytes)
    for unidade in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unidade}"
        n /= 1024
    return f"{n:.1f} PB"


def eh_ip_externo(ip_txt):
    """True se o IP for público (fora da rede local)."""
    try:
        ip = ipaddress.ip_address(ip_txt.split("%")[0])
        return not (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def detectar_tipo_vpn(nome):
    nome_l = nome.lower()
    if nome_l.startswith("zt"):
        return "🌍 ZeroTier"
    if nome_l.startswith("wg"):
        return "🔐 WireGuard"
    if nome_l.startswith(("tun", "tap")):
        return "🔒 OpenVPN/Túnel"
    if "tailscale" in nome_l or nome_l.startswith("ts"):
        return "🐧 Tailscale"
    if nome_l.startswith("ppp"):
        return "☎️ PPP/VPN"
    return None


def consultar_geoip_lote(ips):
    """Descobre país/cidade/empresa de vários IPs de uma vez (ip-api.com,
    até 100 por chamada, consulta anônima). Devolve {ip: dados}."""
    resultado = {}
    for i in range(0, len(ips), 100):
        lote = ips[i:i + 100]
        try:
            corpo = json.dumps([{"query": ip} for ip in lote]).encode()
            idioma_api = "en" if CONFIG.get("idioma") == "en_US" else "pt-BR"
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,status,country,"
                f"countryCode,city,org,isp&lang={idioma_api}",
                data=corpo, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=12) as resp:
                for d in json.load(resp):
                    if d.get("status") == "success":
                        resultado[d["query"]] = d
        except Exception:
            pass  # sem internet ou serviço fora: tabela mostra "?"
    return resultado


def texto_geo(dados):
    """Formata o GeoIP de forma amigável: 🇷🇺 Rússia, Moscou — Empresa XYZ."""
    if not dados:
        return tr("❔ não foi possível descobrir")
    codigo = dados.get("countryCode", "")
    bandeira = "".join(chr(0x1F1E6 + ord(c) - 65)
                       for c in codigo.upper() if c.isalpha())
    lugar = ", ".join(x for x in (dados.get("country"), dados.get("city")) if x)
    org = dados.get("org") or dados.get("isp") or ""
    partes = [p for p in (lugar, org) if p]
    return f"{bandeira} " + " — ".join(partes) if partes else "❔"


def notificar(titulo, texto, urgencia="normal"):
    """Notificação DE VERDADE no sistema do KDE (aparece no canto configurado
    no Plasma, com histórico), sem janela própria do Qt.

    Detalhe importante: como o app roda como root, o DBus de sessão do
    usuário recusa a conexão do root — então o notify-send é executado COMO O
    USUÁRIO dono da pasta (runuser), e aí o KDE aceita e integra."""
    if not shutil.which("notify-send"):
        return False
    base = ["notify-send", "-a", "Network Monitor", "-i", "security-high",
            "-u", urgencia, titulo, texto]
    uid, _, _ = usuario_real()
    if os.geteuid() == 0 and uid != 0:
        try:
            nome = pwd.getpwuid(uid).pw_name
        except KeyError:
            return False
        cmd = ["/usr/sbin/runuser", "-u", nome, "--", "env",
               f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
               f"XDG_RUNTIME_DIR=/run/user/{uid}"] + base
    else:
        cmd = base
    ok, _ = rodar(cmd, timeout=8)
    return ok


# ------------------------------------------------------------- atualização

def versao_num(texto):
    return tuple(int(n) for n in re.findall(r"\d+", texto)[:3])


def rodar_atualizador(*args, espera=300):
    """Roda o atualizar.py como o dono da pasta. Devolve (deu certo, texto)."""
    cmd = [sys.executable, "-I", os.path.join(PASTA_APP, "atualizar.py"), *args]
    uid, _, casa = usuario_real()
    if os.geteuid() == 0 and uid != 0:
        try:
            nome = pwd.getpwuid(uid).pw_name
        except KeyError:
            return False, "?"
        cmd = ["/usr/sbin/runuser", "-u", nome, "--", "env", f"HOME={casa}"] + cmd
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors="replace", timeout=espera)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


# ------------------------------------------------------- coleta em 2º plano

class Coletor(QObject):
    """Roda comandos demorados fora da interface (sem travar a tela)."""
    dados_firewall = Signal(dict)
    dados_vpn = Signal(list)
    dados_conexoes = Signal(list)
    dados_alertas = Signal(list)

    _ciclo = 0
    _cache_firewall = None
    periodo = "-24h"  # ajustado pela interface: -24h, -3d, -7d, -30d

    def coletar_tudo(self):
        # As consultas detalhadas ao firewalld são lentas (polkit ~6s cada);
        # por isso rodam só a cada 8 ciclos (~1 min). O estado ligado/desligado
        # é sempre atual (systemctl é instantâneo).
        if self._ciclo % 8 == 0 or self._cache_firewall is None:
            self._cache_firewall = self._firewall_completo()
        else:
            ativo = self._firewall_ativo()
            if ativo != self._cache_firewall["ativo"]:
                self._cache_firewall = self._firewall_completo()
        self._ciclo += 1
        self.dados_firewall.emit(self._cache_firewall)
        self.dados_vpn.emit(self._vpns())
        self.dados_conexoes.emit(self._conexoes())
        self.dados_alertas.emit(self._alertas())

    # ---- firewalld
    @staticmethod
    def _firewall_ativo():
        ok, saida = rodar(["systemctl", "is-active", "firewalld"], timeout=5)
        return ok and "active" in saida

    def _firewall_completo(self):
        info = {"ativo": self._firewall_ativo(), "zona": "?", "servicos": [],
                "portas": [], "log_negados": "?", "zonas_ativas": ""}
        if info["ativo"]:
            ok, z = rodar(["firewall-cmd", "--get-default-zone"], timeout=12)
            if ok:
                info["zona"] = z.strip()
            ok, s = rodar(["firewall-cmd", "--list-services"], timeout=12)
            if ok:
                info["servicos"] = s.split()
            ok, p = rodar(["firewall-cmd", "--list-ports"], timeout=12)
            if ok:
                info["portas"] = p.split()
            ok, ld = rodar(["firewall-cmd", "--get-log-denied"], timeout=12)
            if ok:
                info["log_negados"] = ld.strip()
            ok, za = rodar(["firewall-cmd", "--get-active-zones"], timeout=12)
            if ok:
                info["zonas_ativas"] = za.strip()
        return info

    # ---- VPNs
    def _vpns(self):
        vpns = []
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for nome, st in stats.items():
            tipo = detectar_tipo_vpn(nome)
            if tipo:
                ips = [a.address for a in addrs.get(nome, [])
                       if a.family in (socket.AF_INET, socket.AF_INET6)]
                vpns.append({"nome": nome, "tipo": tipo,
                             "ativa": st.isup, "ips": ips, "detalhe": ""})
        if shutil.which("zerotier-cli"):
            ok, saida = rodar(["zerotier-cli", "listnetworks"])
            if ok:
                for linha in saida.splitlines():
                    if linha.startswith("200 listnetworks") and "<nwid>" not in linha:
                        partes = linha.split()
                        if len(partes) >= 6:
                            rede_id, nome_rede, status = partes[2], partes[3], partes[5]
                            for v in vpns:
                                if "ZeroTier" in v["tipo"]:
                                    v["detalhe"] = f"rede {nome_rede} ({rede_id}) — {status}"
        if shutil.which("wg"):
            ok, saida = rodar(["wg", "show"])
            if ok and saida.strip():
                for v in vpns:
                    if "WireGuard" in v["tipo"]:
                        v["detalhe"] = "sessão WireGuard ativa"
        return vpns

    # ---- conexões ativas (ss)
    def _conexoes(self):
        conexoes = []
        ok, saida = rodar(["ss", "-tunap"], timeout=8)
        if not ok:
            return conexoes
        for linha in saida.splitlines()[1:]:
            partes = linha.split()
            # formato: proto estado recvq sendq local remoto [processo]
            if len(partes) < 6:
                continue
            proto = partes[0].upper()
            estado = partes[1]
            local, remoto = partes[4], partes[5]
            processo = ""
            m = re.search(r'users:\(\("([^"]+)"', linha)
            if m:
                processo = m.group(1)
            ip_remoto = remoto.rsplit(":", 1)[0].strip("[]")
            conexoes.append({
                "proto": proto, "estado": estado, "local": local,
                "remoto": remoto, "processo": processo,
                "externo": eh_ip_externo(ip_remoto),
            })
        return conexoes

    # ---- alertas de segurança (journal)
    def _alertas(self):
        alertas = []
        periodo = self.periodo
        tempo_max = 15 if periodo == "-24h" else 45
        # 1) Bloqueios do firewalld no kernel (precisa de LogDenied ligado)
        ok, saida = rodar(["journalctl", "-k", "--since", periodo,
                           "--no-pager", "-q", "-g", "REJECT|DROP|_DROP|_REJECT"],
                          timeout=tempo_max)
        if ok:
            for linha in saida.splitlines()[-4000:]:
                m_src = re.search(r"SRC=([0-9a-fA-F.:]+)", linha)
                if not m_src:
                    continue
                m_dpt = re.search(r"DPT=(\d+)", linha)
                m_spt = re.search(r"SPT=(\d+)", linha)
                m_dst = re.search(r"DST=([0-9a-fA-F.:]+)", linha)
                m_proto = re.search(r"PROTO=(\w+)", linha)
                m_data = re.match(r"^(\w+\s+\d+\s+[\d:]+)", linha)
                m_iface = re.search(r"IN=(\S+)", linha)
                # zona do firewalld aparece no prefixo do log,
                # ex.: "filter_IN_public_REJECT:" → zona "public"
                m_zona = re.search(r"IN_(\w+?)_(?:REJECT|DROP)", linha)
                ip = m_src.group(1)
                alertas.append({
                    "quando": m_data.group(1) if m_data else "",
                    "tipo": "🧱 Bloqueado pelo firewall",
                    "ip": ip,
                    "proto": m_proto.group(1) if m_proto else "?",
                    "porta": m_dpt.group(1) if m_dpt else "?",
                    "ipv6": ":" in ip,
                    "externo": eh_ip_externo(ip),
                    "zona": m_zona.group(1) if m_zona else "?",
                    "iface": m_iface.group(1) if m_iface else "?",
                    "dst": m_dst.group(1) if m_dst else "?",
                    "porta_origem": m_spt.group(1) if m_spt else "?",
                })
        # 2) Tentativas de login SSH que falharam
        ok, saida = rodar(["journalctl", "-u", "sshd", "--since", periodo,
                           "--no-pager", "-q", "-g", "Failed|Invalid"],
                          timeout=tempo_max)
        if ok:
            for linha in saida.splitlines()[-2000:]:
                m = re.search(r"from ([0-9a-fA-F.:]+)", linha)
                if not m:
                    continue
                m_data = re.match(r"^(\w+\s+\d+\s+[\d:]+)", linha)
                ip = m.group(1)
                alertas.append({
                    "quando": m_data.group(1) if m_data else "",
                    "tipo": "🔑 Tentativa de login SSH",
                    "ip": ip, "proto": "TCP", "porta": "22",
                    "ipv6": ":" in ip,
                    "externo": eh_ip_externo(ip),
                    "zona": "—", "iface": "—", "dst": "—",
                    "porta_origem": "—",
                })
        alertas.reverse()  # mais recentes primeiro
        return alertas[:3000]


# --------------------------------------------------------------- widgets

class Cartao(QFrame):
    """Cartão de resumo com emoji grande, título e valor."""

    def __init__(self, emoji, titulo):
        super().__init__()
        self.setObjectName("cartao")
        self.setFrameShape(QFrame.StyledPanel)
        lay = QVBoxLayout(self)
        lay.setSpacing(4)
        self.lbl_emoji = QLabel(emoji)
        self.lbl_emoji.setStyleSheet("font-size: 34px;")
        self.lbl_titulo = QLabel(titulo)
        self.lbl_valor = QLabel("—")
        self.lbl_valor.setWordWrap(True)
        for w in (self.lbl_emoji, self.lbl_titulo, self.lbl_valor):
            w.setAlignment(Qt.AlignCenter)
            lay.addWidget(w)
        self.restilar()

    def restilar(self):
        self.lbl_titulo.setStyleSheet(
            f"font-size: 13px; color: {TEMA['texto_sec']};")

    def definir(self, texto, cor=None):
        self.lbl_valor.setText(texto)
        cor_css = f"color: {cor};" if cor else ""
        self.lbl_valor.setStyleSheet(f"font-size: 17px; font-weight: bold; {cor_css}")


class GraficoTrafego(QWidget):
    """Gráfico simples ao vivo: download (verde) e upload (laranja)."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(160)
        self.download = deque(maxlen=120)
        self.upload = deque(maxlen=120)

    def adicionar(self, rx, tx):
        self.download.append(rx)
        self.upload.append(tx)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor(TEMA["painel"]))
        if len(self.download) < 2:
            p.setPen(QColor(TEMA["texto_sec"]))
            p.drawText(self.rect(), Qt.AlignCenter,
                       tr("⏳ Coletando dados de tráfego..."))
            return
        maximo = max(max(self.download), max(self.upload), 1024)
        for dados, cor in ((self.download, "#4caf50"), (self.upload, "#ff9800")):
            pontos = QPolygonF()
            n = len(dados)
            for i, v in enumerate(dados):
                x = i * w / max(n - 1, 1)
                y = h - 8 - (v / maximo) * (h - 30)
                pontos.append(QPointF(x, y))
            p.setPen(QPen(QColor(cor), 2))
            p.drawPolyline(pontos)
        p.setPen(QColor(TEMA["texto"]))
        p.drawText(10, 18,
                   f"{tr('⬇️ Download')}: {humano(self.download[-1])}/s   "
                   f"{tr('⬆️ Upload')}: {humano(self.upload[-1])}/s   "
                   f"({tr('pico')}: {humano(maximo)}/s)")


def criar_tabela(colunas):
    t = QTableWidget(0, len(colunas))
    t.setHorizontalHeaderLabels(colunas)
    # colunas redimensionáveis pelo usuário (arraste a divisória do cabeçalho)
    cab = t.horizontalHeader()
    cab.setSectionResizeMode(QHeaderView.Interactive)
    cab.setStretchLastSection(True)
    cab.setDefaultSectionSize(150)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QTableWidget.NoEditTriggers)
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(QTableWidget.SelectRows)
    return t


def preencher_tabela(tabela, linhas, cor_por_linha=None, dados=None):
    """Preenche a tabela. `dados` (opcional) anexa um objeto Python por linha,
    recuperável com item(linha, 0).data(Qt.UserRole) mesmo após ordenar."""
    ordenavel = tabela.isSortingEnabled()
    tabela.setSortingEnabled(False)
    tabela.setRowCount(len(linhas))
    for i, linha in enumerate(linhas):
        for j, valor in enumerate(linha):
            item = QTableWidgetItem(str(valor))
            if cor_por_linha and cor_por_linha[i]:
                item.setForeground(QBrush(QColor(cor_por_linha[i])))
            if j == 0 and dados is not None:
                item.setData(Qt.UserRole, dados[i])
            tabela.setItem(i, j, item)
    tabela.setSortingEnabled(ordenavel)


def filtrar_tabela(tabela, texto):
    """Esconde linhas que não contêm o texto (em qualquer coluna)."""
    texto = texto.lower().strip()
    for i in range(tabela.rowCount()):
        visivel = not texto or any(
            tabela.item(i, j) and texto in tabela.item(i, j).text().lower()
            for j in range(tabela.columnCount()))
        tabela.setRowHidden(i, not visivel)


def icone_emoji(emoji):
    """Cria um QIcon a partir de um emoji (para janela e bandeja)."""
    pm = QPixmap(64, 64)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    fonte = QFont()
    fonte.setPixelSize(52)
    p.setFont(fonte)
    p.drawText(pm.rect(), Qt.AlignCenter, emoji)
    p.end()
    return QIcon(pm)


class TarefaObjeto(QThread):
    """Roda uma função demorada e devolve o resultado (objeto) via sinal."""
    pronto = Signal(object)

    def __init__(self, funcao, parent=None):
        super().__init__(parent)
        self._funcao = funcao

    def run(self):
        try:
            resultado = self._funcao()
        except Exception:
            resultado = {}
        self.pronto.emit(resultado)


class TarefaTexto(QThread):
    """Roda uma função demorada (whois, DNS) e devolve o texto via sinal."""
    pronto = Signal(str)

    def __init__(self, funcao, parent=None):
        super().__init__(parent)
        self._funcao = funcao

    def run(self):
        try:
            resultado = self._funcao()
        except Exception as e:
            resultado = f"(erro: {e})"
        self.pronto.emit(resultado)


class DialogoDetalheAlerta(QDialog):
    """Duplo clique em um alerta abre esta janela: visão para quem entende
    de redes — zona do firewall, interface, DNS reverso, whois, histórico
    do IP e comandos prontos."""

    def __init__(self, alerta, todos_alertas, geo=None, parent=None):
        super().__init__(parent)
        ip = alerta["ip"]
        self.setWindowTitle(tr("🔍 Detalhes do alerta — {ip}").format(ip=ip))
        self.resize(740, 660)
        lay = QVBoxLayout(self)

        mesmos = [a for a in todos_alertas if a["ip"] == ip]
        portas = sorted({a["porta"] for a in mesmos})
        protos = sorted({a["proto"] for a in mesmos})
        zonas = sorted({a.get("zona", "?") for a in mesmos} - {"—", "?"})
        geo_txt = (texto_geo(geo) if (geo or alerta["externo"])
                   else tr("🏠 rede local"))

        # por onde entrou? zona + interface (detecta VPN!)
        zona = alerta.get("zona", "?")
        iface = alerta.get("iface", "?")
        tipo_vpn = detectar_tipo_vpn(iface) if iface not in ("?", "—") else None
        if CONFIG.get("idioma") == "en_US":
            entrada = f"<b>🧭 Firewall zone:</b> {zona}   |   " \
                      f"<b>interface:</b> {iface}"
            if tipo_vpn:
                entrada += (f"<br>⚠️ <b>This attempt came in THROUGH THE VPN "
                            f"({tipo_vpn})</b> — not the regular internet path!")
            destino = (f"<b>🎯 Target:</b> {alerta.get('dst', '?')} port "
                       f"{alerta['porta']} ({alerta['proto']}), "
                       f"attacker's source port: "
                       f"{alerta.get('porta_origem', '?')}")
            historico = (f"<b>🔁 History of this IP in the analyzed period:</b> "
                         f"{len(mesmos)} occurrence(s), targeted ports: "
                         f"{', '.join(portas)}, protocols: {', '.join(protos)}"
                         + (f", zones: {', '.join(zonas)}" if zonas else ""))
            rot_quando, rot_origem = "When", "Source IP"
            rot_geo = "Where from (GeoIP)"
            rot_whois = "🕵️ Whois (IP owner / provider / country):"
            rot_cmd = ("🧰 Ready-to-copy commands to investigate (this app "
                       "only monitors, it never blocks):")
        else:
            entrada = f"<b>🧭 Zona do firewall:</b> {zona}   |   " \
                      f"<b>interface:</b> {iface}"
            if tipo_vpn:
                entrada += (f"<br>⚠️ <b>Esta tentativa entrou PELA VPN "
                            f"({tipo_vpn})</b> — não pelo caminho normal da "
                            f"internet!")
            destino = (f"<b>🎯 Alvo:</b> {alerta.get('dst', '?')} porta "
                       f"{alerta['porta']} ({alerta['proto']}), "
                       f"porta de origem do atacante: "
                       f"{alerta.get('porta_origem', '?')}")
            historico = (f"<b>🔁 Histórico deste IP no período analisado:</b> "
                         f"{len(mesmos)} ocorrência(s), portas alvo: "
                         f"{', '.join(portas)}, protocolos: {', '.join(protos)}"
                         + (f", zonas: {', '.join(zonas)}" if zonas else ""))
            rot_quando, rot_origem = "Quando", "IP de origem"
            rot_geo = "De onde veio (GeoIP)"
            rot_whois = "🕵️ Whois (dono do IP / provedor / país):"
            rot_cmd = ("🧰 Comandos prontos para investigar (copie e cole no "
                       "terminal — este app só monitora, não bloqueia):")

        cab = QLabel(
            f"<h3>{tr(alerta['tipo'])}</h3>"
            f"<p><b>📅 {rot_quando}:</b> {alerta['quando'] or '—'}<br>"
            f"<b>🌍 {rot_origem}:</b> <code>{ip}</code> "
            f"({'IPv6' if alerta['ipv6'] else 'IPv4'}, "
            f"{'internet ⚠️' if alerta['externo'] else '🏠 LAN'})<br>"
            f"<b>📍 {rot_geo}:</b> {geo_txt}<br>"
            f"{entrada}<br>{destino}</p>"
            f"<p>{historico}</p>")
        cab.setWordWrap(True)
        lay.addWidget(cab)

        self.lbl_rdns = QLabel(tr("⏳ Consultando DNS reverso..."))
        lay.addWidget(self.lbl_rdns)

        lay.addWidget(QLabel(f"<b>{rot_whois}</b>"))
        self.txt_whois = QTextEdit(readOnly=True)
        self.txt_whois.setPlainText(tr("⏳ Consultando whois..."))
        lay.addWidget(self.txt_whois, 2)

        lay.addWidget(QLabel(f"<b>{rot_cmd}</b>"))
        familia = "ipv6" if alerta["ipv6"] else "ipv4"
        self._comandos = (
            f"ping -c 4 {ip}\n"
            f"traceroute {ip}\n"
            f"whois {ip}\n"
            f"sudo journalctl -k -g '{ip}' --since -7d --no-pager\n"
            f"# Bloquear este IP no firewalld (decisão sua — o app não bloqueia):\n"
            f"sudo firewall-cmd --permanent --add-rich-rule='rule family=\"{familia}\" "
            f"source address=\"{ip}\" drop' && sudo firewall-cmd --reload\n")
        txt_cmd = QTextEdit(readOnly=True)
        txt_cmd.setPlainText(self._comandos)
        txt_cmd.setMaximumHeight(140)
        lay.addWidget(txt_cmd, 1)

        botoes = QHBoxLayout()
        b_ip = QPushButton(tr("📋 Copiar IP"))
        b_ip.clicked.connect(lambda: QApplication.clipboard().setText(ip))
        b_cmd = QPushButton(tr("📋 Copiar comandos"))
        b_cmd.clicked.connect(
            lambda: QApplication.clipboard().setText(self._comandos))
        b_fechar = QPushButton(tr("Fechar"))
        b_fechar.clicked.connect(self.close)
        botoes.addWidget(b_ip)
        botoes.addWidget(b_cmd)
        botoes.addStretch()
        botoes.addWidget(b_fechar)
        lay.addLayout(botoes)

        # consultas em segundo plano (não travam a janela)
        def rdns():
            try:
                nome = socket.gethostbyaddr(ip)[0]
                return f"🌐 DNS: {nome}"
            except OSError:
                return "🌐 DNS: —"

        def whois():
            if not shutil.which("whois"):
                return ("'whois' não está instalado / not installed.\n"
                        "sudo zypper install whois")
            ok, saida = rodar(["whois", ip], timeout=20)
            return saida.strip() or "(sem resposta / no answer)"

        self._t1 = TarefaTexto(rdns, self)
        self._t1.pronto.connect(self.lbl_rdns.setText)
        self._t1.start()
        self._t2 = TarefaTexto(whois, self)
        self._t2.pronto.connect(self.txt_whois.setPlainText)
        self._t2.start()

    def closeEvent(self, ev):
        # solta as consultas pendentes para não emitirem em widgets destruídos
        for t in (self._t1, self._t2):
            try:
                t.pronto.disconnect()
            except (RuntimeError, TypeError):
                pass
        super().closeEvent(ev)


# ------------------------------------------------------------ janela principal

class JanelaPrincipal(QMainWindow):
    pedir_coleta = Signal()

    def __init__(self):
        super().__init__()
        titulo = APP_TITULO
        if os.geteuid() == 0:
            titulo += "  ✅"
        self.setWindowTitle(titulo)
        self.setWindowIcon(icone_emoji("🛡️"))
        self.resize(1150, 760)
        self._contadores_antigos = None
        self._alertas_atuais = []
        self._saindo = False
        self._avisou_bandeja = False
        self._externos_anteriores = None
        self._geo_cache = {}      # ip -> dados do GeoIP (ou None se falhou)
        self._geo_thread = None
        self._geo_pendentes = []

        self._criar_menu()

        abas = QTabWidget()
        self.setCentralWidget(abas)
        abas.addTab(self._aba_resumo(), tr("🏠 Resumo"))
        abas.addTab(self._aba_interfaces(), tr("🌐 Placas de Rede"))
        abas.addTab(self._aba_trafego(), tr("📊 Tráfego"))
        abas.addTab(self._aba_firewall(), tr("🧱 Firewall"))
        abas.addTab(self._aba_vpn(), tr("🔒 VPNs"))
        abas.addTab(self._aba_conexoes(), tr("🔌 Conexões"))
        abas.addTab(self._aba_alertas(), tr("🚨 Alertas de Invasão"))
        abas.addTab(self._aba_ajuda(), tr("❓ Ajuda"))

        # ícone na bandeja do sistema (system tray do KDE); se a bandeja não
        # estiver disponível agora, tenta de novo a cada 5 s
        self.bandeja = None
        self._criar_bandeja()
        if not self.bandeja:
            self._timer_bandeja = QTimer(self, interval=5000,
                                         timeout=self._criar_bandeja)
            self._timer_bandeja.start()

        self.statusBar().showMessage(tr("⏳ Iniciando monitoramento..."))

        # coletor em thread separada
        self._thread = QThread(self)
        self._coletor = Coletor()
        self._coletor.moveToThread(self._thread)
        self.pedir_coleta.connect(self._coletor.coletar_tudo)
        self._coletor.dados_firewall.connect(self._atualizar_firewall)
        self._coletor.dados_vpn.connect(self._atualizar_vpns)
        self._coletor.dados_conexoes.connect(self._atualizar_conexoes)
        self._coletor.dados_alertas.connect(self._atualizar_alertas)
        self._thread.start()

        self._timer_rapido = QTimer(self, interval=INTERVALO_RAPIDO_MS,
                                    timeout=self._atualizar_rapido)
        self._timer_rapido.start()
        self._timer_lento = QTimer(self, interval=INTERVALO_LENTO_MS,
                                   timeout=self.pedir_coleta.emit)
        self._timer_lento.start()
        self._atualizar_rapido()
        self.pedir_coleta.emit()

    # ---------------- menu de preferências ----------------

    def _criar_menu(self):
        menu = self.menuBar().addMenu(tr("⚙️ Preferências"))

        m_tema = menu.addMenu(tr("🎨 Tema"))
        self._acoes_tema = {}
        for chave, t in TEMAS.items():
            acao = m_tema.addAction(t["rotulo"])
            acao.setCheckable(True)
            acao.setChecked(CONFIG.get("tema") == chave)
            acao.triggered.connect(lambda _=False, c=chave: self._mudar_tema(c))
            self._acoes_tema[chave] = acao

        m_idioma = menu.addMenu(tr("🌐 Idioma / Language"))
        self._acoes_idioma = {}
        for chave, rotulo in (("pt_BR", "🇧🇷 Português (pt_BR)"),
                              ("en_US", "🇺🇸 English (en_US)")):
            acao = m_idioma.addAction(rotulo)
            acao.setCheckable(True)
            acao.setChecked(CONFIG.get("idioma") == chave)
            acao.triggered.connect(lambda _=False, c=chave: self._mudar_idioma(c))
            self._acoes_idioma[chave] = acao

        m_fechar = menu.addMenu(tr("🚪 Ao fechar a janela"))
        self._acoes_fechar = {}
        for chave, rotulo in (("perguntar", tr("❓ Perguntar sempre")),
                              ("bandeja", tr("🫥 Minimizar para a bandeja (sem perguntar)")),
                              ("sair", tr("❌ Sair (sem perguntar)"))):
            acao = m_fechar.addAction(rotulo)
            acao.setCheckable(True)
            acao.setChecked(CONFIG.get("ao_fechar") == chave)
            acao.triggered.connect(lambda _=False, c=chave: self._mudar_fechar(c))
            self._acoes_fechar[chave] = acao

        menu.addSeparator()
        self._versao_nova = ""
        self._tarefa_versao = None
        self._acao_atualizar = menu.addAction(tr("⬆️ Procurar atualização"))
        self._acao_atualizar.triggered.connect(
            lambda _=False: self._atualizar_app() if self._versao_nova
            else self._procurar_versao(True))
        # procura sozinho 1 min depois de abrir e depois uma vez por dia
        self._timer_versao = QTimer(self, interval=24 * 3600 * 1000,
                                    timeout=lambda: self._procurar_versao(False))
        self._timer_versao.start()
        QTimer.singleShot(60 * 1000, lambda: self._procurar_versao(False))

    def _em_segundo_plano(self, funcao, quando_pronto):
        if self._tarefa_versao is not None:
            return
        tarefa = TarefaObjeto(funcao, self)

        def pronto(resultado):
            self._tarefa_versao = None
            quando_pronto(resultado or (False, "?"))
        tarefa.pronto.connect(pronto)
        tarefa.finished.connect(tarefa.deleteLater)
        self._tarefa_versao = tarefa
        tarefa.start()

    def _procurar_versao(self, pediu):
        def pronto(resultado):
            ok, texto = resultado
            if ok and versao_num(texto) > versao_num(VERSAO):
                avisar = texto != self._versao_nova
                self._versao_nova = texto
                self._acao_atualizar.setText(
                    tr("⬆️ Atualizar para a {v}").format(v=texto))
                if pediu:
                    self._atualizar_app()
                elif avisar:
                    self._notificar(
                        tr("⬆️ Saiu o Network Monitor {v}").format(v=texto),
                        tr("Para instalar: menu ⚙️ Preferências → Atualizar."))
            elif pediu and ok:
                QMessageBox.information(
                    self, "Network Monitor",
                    tr("✅ Você já tem a última versão, {v}.").format(v=VERSAO))
            elif pediu:
                QMessageBox.warning(
                    self, "Network Monitor",
                    tr("Não deu para procurar atualização:") + "\n\n" + texto)
        self._em_segundo_plano(lambda: rodar_atualizador("ultima", espera=60),
                               pronto)

    def _atualizar_app(self):
        versao = self._versao_nova
        if QMessageBox.question(
                self, "Network Monitor",
                tr("Instalar o Network Monitor {v} agora? O programa baixa, "
                   "confere, instala e abre de novo.").format(v=versao)
        ) != QMessageBox.Yes:
            return

        def pronto(resultado):
            ok, texto = resultado
            self._acao_atualizar.setEnabled(True)
            self._acao_atualizar.setText(
                tr("⬆️ Atualizar para a {v}").format(v=versao))
            if not ok:
                QMessageBox.warning(
                    self, "Network Monitor",
                    tr("A atualização não deu certo:") + "\n\n" + texto)
                return
            self.encerrar_coleta()
            sys.stdout.flush()
            os.execv(sys.executable, [sys.executable,
                                      os.path.join(PASTA_APP, "monitor_rede.py")])

        self._acao_atualizar.setEnabled(False)
        self._acao_atualizar.setText(tr("⏳ Atualizando..."))
        self._em_segundo_plano(lambda: rodar_atualizador("instalar", versao),
                               pronto)

    def _mudar_tema(self, chave):
        global TEMA
        TEMA = TEMAS[chave]
        CONFIG["tema"] = chave
        salvar_config()
        QApplication.instance().setStyleSheet(css_tema(TEMA))
        for c in (self.cartao_firewall, self.cartao_internet, self.cartao_vpn,
                  self.cartao_placas, self.cartao_trafego, self.cartao_alertas):
            c.restilar()
        self._atualizar_veredito()
        for chave2, acao in self._acoes_tema.items():
            acao.setChecked(chave2 == chave)

    def _mudar_idioma(self, chave):
        CONFIG["idioma"] = chave
        salvar_config()
        for chave2, acao in self._acoes_idioma.items():
            acao.setChecked(chave2 == chave)
        resp = QMessageBox.question(
            self, tr("Reiniciar para aplicar o idioma?"),
            tr("O idioma será aplicado ao reiniciar o programa. "
               "Reiniciar agora?"))
        if resp == QMessageBox.Yes:
            self.encerrar_coleta()
            os.execv(sys.executable, [sys.executable,
                                      os.path.join(PASTA_APP, "monitor_rede.py")])

    def _mudar_fechar(self, chave):
        CONFIG["ao_fechar"] = chave
        salvar_config()
        for chave2, acao in self._acoes_fechar.items():
            acao.setChecked(chave2 == chave)

    # ---------------- abas ----------------

    def _aba_resumo(self):
        w = QWidget()
        lay = QVBoxLayout(w)

        self.lbl_veredito = QLabel(tr("⏳ Analisando sua rede..."))
        self.lbl_veredito.setAlignment(Qt.AlignCenter)
        self.lbl_veredito.setWordWrap(True)
        self._estilo_veredito(TEMA["texto"])
        lay.addWidget(self.lbl_veredito)

        grade = QGridLayout()
        grade.setSpacing(10)
        self.cartao_firewall = Cartao("🧱", tr("Firewall (firewalld)"))
        self.cartao_internet = Cartao("🌍", tr("Internet"))
        self.cartao_vpn = Cartao("🔒", tr("VPNs"))
        self.cartao_placas = Cartao("🌐", tr("Placas de rede ativas"))
        self.cartao_trafego = Cartao("📊", tr("Tráfego agora"))
        self.cartao_alertas = Cartao("🚨", tr("Alertas no período"))
        cartoes = [self.cartao_firewall, self.cartao_internet, self.cartao_vpn,
                   self.cartao_placas, self.cartao_trafego, self.cartao_alertas]
        for i, c in enumerate(cartoes):
            grade.addWidget(c, i // 3, i % 3)
        lay.addLayout(grade)

        caixa = QGroupBox(tr("📖 O que isso significa?"))
        v = QVBoxLayout(caixa)
        self.lbl_explicacao = QLabel(tr(
            "Este painel mostra a saúde da sua rede em linguagem simples.\n"
            "🟢 Verde = tudo bem   🟡 Amarelo = atenção   🔴 Vermelho = problema.\n"
            "Se alguém tentar entrar no seu computador, o cartão 🚨 Alertas mostra "
            "quantas tentativas foram bloqueadas — clique na aba \"🚨 Alertas de "
            "Invasão\" para ver o IP de quem tentou, a data e a hora."))
        self.lbl_explicacao.setWordWrap(True)
        v.addWidget(self.lbl_explicacao)
        lay.addWidget(caixa)
        lay.addStretch()
        return w

    def _estilo_veredito(self, cor):
        self.lbl_veredito.setStyleSheet(
            f"font-size: 20px; font-weight: bold; padding: 14px; color: {cor}; "
            f"background: {TEMA['painel']}; border-radius: 10px;")

    def _aba_interfaces(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(QLabel(tr("🌐 Todas as placas e interfaces de rede do computador "
                                "(cabo, Wi-Fi, VPNs e virtuais):")))
        self.tab_interfaces = criar_tabela(
            [tr("Interface"), tr("Status"), tr("Endereço IPv4"),
             tr("Endereço IPv6"), tr("MAC"), tr("⬇️ Recebido"),
             tr("⬆️ Enviado"), tr("Pacotes ⬇️/⬆️")])
        lay.addWidget(self.tab_interfaces)
        return w

    def _aba_trafego(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(QLabel(tr("📊 Tráfego total da rede ao vivo — verde é o que chega "
                                "(download), laranja é o que sai (upload):")))
        divisor = QSplitter(Qt.Vertical)
        self.grafico = GraficoTrafego()
        divisor.addWidget(self.grafico)
        self.tab_trafego = criar_tabela(
            [tr("Interface"), tr("⬇️ Velocidade download"),
             tr("⬆️ Velocidade upload"), tr("⬇️ Total recebido"),
             tr("⬆️ Total enviado"), tr("Erros"), tr("Descartados")])
        divisor.addWidget(self.tab_trafego)
        divisor.setStretchFactor(1, 1)
        lay.addWidget(divisor)
        return w

    def _aba_firewall(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.lbl_fw_estado = QLabel(tr("⏳ Verificando o firewalld..."))
        self.lbl_fw_estado.setStyleSheet("font-size: 16px; font-weight: bold;")
        lay.addWidget(self.lbl_fw_estado)
        self.txt_firewall = QTextEdit(readOnly=True)
        lay.addWidget(self.txt_firewall)
        linha = QHBoxLayout()
        btn = QPushButton(tr("🔎 Ativar registro de bloqueios (recomendado)"))
        btn.setToolTip("Liga o LogDenied do firewalld para a aba de Alertas "
                       "mostrar quem o firewall bloqueou.")
        btn.clicked.connect(self._ativar_log_firewall)
        linha.addWidget(btn)
        linha.addStretch()
        lay.addLayout(linha)
        return w

    def _aba_vpn(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(QLabel(tr("🔒 VPNs e túneis detectados automaticamente "
                                "(ZeroTier, WireGuard, OpenVPN, Tailscale...):")))
        self.tab_vpn = criar_tabela(
            [tr("Tipo"), tr("Interface"), tr("Status"),
             tr("Endereços IP"), tr("Detalhes")])
        lay.addWidget(self.tab_vpn)
        self.lbl_vpn_dica = QLabel("")
        self.lbl_vpn_dica.setWordWrap(True)
        lay.addWidget(self.lbl_vpn_dica)
        return w

    def _aba_conexoes(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.lbl_conexoes = QLabel("")
        lay.addWidget(self.lbl_conexoes)
        self.ed_filtro_conexoes = QLineEdit()
        self.ed_filtro_conexoes.setPlaceholderText(
            tr("🔎 Filtrar conexões... (programa, IP, porta, estado)"))
        self.ed_filtro_conexoes.setClearButtonEnabled(True)
        self.ed_filtro_conexoes.textChanged.connect(
            lambda t: filtrar_tabela(self.tab_conexoes, t))
        lay.addWidget(self.ed_filtro_conexoes)
        self.tab_conexoes = criar_tabela(
            [tr("Protocolo"), tr("Estado"), tr("Endereço local"),
             tr("Endereço remoto"), tr("Programa"), tr("🌍 Externo?")])
        self.tab_conexoes.setSortingEnabled(True)
        lay.addWidget(self.tab_conexoes)
        return w

    def _aba_alertas(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.lbl_alertas_titulo = QLabel("")
        self.lbl_alertas_titulo.setWordWrap(True)
        lay.addWidget(self.lbl_alertas_titulo)

        barra = QHBoxLayout()
        self.cb_periodo = QComboBox()
        for rotulo, valor in ((tr("🕐 Últimas 24 horas"), "-24h"),
                              (tr("🕒 Últimos 3 dias"), "-3d"),
                              (tr("📅 Últimos 7 dias"), "-7d"),
                              (tr("🗓️ Últimos 30 dias"), "-30d")):
            self.cb_periodo.addItem(rotulo, valor)
        self.cb_periodo.currentIndexChanged.connect(self._mudar_periodo)
        barra.addWidget(self.cb_periodo)
        self.ed_filtro_alertas = QLineEdit()
        self.ed_filtro_alertas.setPlaceholderText(
            tr("🔎 Filtrar alertas... (digite um IP, país, porta, protocolo ou tipo)"))
        self.ed_filtro_alertas.setClearButtonEnabled(True)
        self.ed_filtro_alertas.textChanged.connect(
            lambda t: filtrar_tabela(self.tab_alertas, t))
        barra.addWidget(self.ed_filtro_alertas, 1)
        b_atu = QPushButton(tr("🔄 Atualizar agora"))
        b_atu.clicked.connect(self.pedir_coleta.emit)
        barra.addWidget(b_atu)
        b_exp = QPushButton(tr("📤 Exportar (CSV/TXT)"))
        b_exp.clicked.connect(self._exportar_alertas)
        barra.addWidget(b_exp)
        lay.addLayout(barra)

        self.tab_alertas = criar_tabela(
            [tr("📅 Data/Hora"), tr("Tipo de tentativa"),
             tr("🌍 IP de quem tentou"), tr("📍 De onde veio? (GeoIP)"),
             tr("Protocolo"), tr("Porta"), tr("IPv6?"),
             tr("Vindo da internet?")])
        self.tab_alertas.setSortingEnabled(True)
        self.tab_alertas.itemDoubleClicked.connect(self._detalhar_alerta)
        lay.addWidget(self.tab_alertas)
        self.lbl_alertas_dica = QLabel("")
        self.lbl_alertas_dica.setWordWrap(True)
        self.lbl_alertas_dica.setStyleSheet(f"color: {TEMA['aviso']};")
        lay.addWidget(self.lbl_alertas_dica)
        self._atualizar_titulo_alertas()
        return w

    def _atualizar_titulo_alertas(self):
        rotulo = self.cb_periodo.currentText().lower()
        self.lbl_alertas_titulo.setText(
            tr("🚨 Tentativas de acesso bloqueadas — {p}.\nCada linha mostra "
               "QUEM tentou (IP, inclusive IPv6), DE ONDE veio, QUANDO e POR "
               "ONDE. 💡 Dê DOIS CLIQUES em um alerta para investigar.")
            .format(p=rotulo))

    def _aba_ajuda(self):
        w = QScrollArea()
        w.setWidgetResizable(True)
        if CONFIG.get("idioma") == "en_US":
            html = (
                "<h2>❓ How to use this program</h2>"
                "<p><b>🏠 Overview</b> — network health in plain language. "
                "All 🟢 green? Relax.</p>"
                "<p><b>🌐 Network Interfaces</b> — every card (cable, Wi-Fi) with its "
                "IPv4 and IPv6 addresses. Drag the column dividers to resize.</p>"
                "<p><b>📊 Traffic</b> — live download ⬇️ (green) and upload ⬆️ "
                "(orange), totals, errors, drops. Drag the splitter between the "
                "chart and the table.</p>"
                "<p><b>🧱 Firewall</b> — firewalld is your computer's doorman: state, "
                "zone, open ports/services. Click \"Enable block logging\" so the "
                "Alerts tab can show everything the firewall blocks.</p>"
                "<p><b>🔒 VPNs</b> — auto-detects ZeroTier, WireGuard, OpenVPN, "
                "Tailscale and other tunnels.</p>"
                "<p><b>🔌 Connections</b> — every program talking to the network right "
                "now; orange rows talk to the internet.</p>"
                "<p><b>🚨 Intrusion Alerts</b> — the important part! Blocked attempts "
                "with the <b>attacker's IP</b> (IPv4/IPv6), date/time, protocol, "
                "port and <b>GeoIP</b> (flag, country, city, company). Filter 🔎, "
                "export 📤, pick the period 🗓️ (24h to 30 days) and "
                "<b>double-click</b> an alert for the deep dive: firewall zone, "
                "interface (did it come through the VPN?), whois, reverse DNS, "
                "IP history and ready-to-copy commands.</p>"
                "<h3>🛡️ Tray icon</h3>"
                "<p>Closing the window can minimize to the KDE tray (you choose — "
                "and you can change it later in ⚙️ Preferences). In the tray, the "
                "monitor keeps watching and notifies you of new attempts from the "
                "internet.</p>"
                "<h3>🎨 Themes & language</h3>"
                "<p>⚙️ Preferences → Theme: dark blue, AMOLED black or openSUSE "
                "light green. Language: pt_BR / en_US.</p>")
        else:
            html = (
                "<h2>❓ Como usar este programa</h2>"
                "<p><b>🏠 Resumo</b> — visão geral em linguagem simples. Se estiver tudo "
                "🟢 verde, pode ficar tranquilo.</p>"
                "<p><b>🌐 Placas de Rede</b> — todas as placas (cabo, Wi-Fi) com os "
                "endereços IPv4 e IPv6. Arraste as divisórias do cabeçalho para "
                "redimensionar as colunas.</p>"
                "<p><b>📊 Tráfego</b> — download ⬇️ (verde) e upload ⬆️ (laranja) em "
                "tempo real, com totais, erros e descartes. Arraste a divisória entre "
                "o gráfico e a tabela.</p>"
                "<p><b>🧱 Firewall</b> — o firewalld é o \"porteiro\" do computador: "
                "estado, zona, portas/serviços abertos. Clique em \"Ativar registro "
                "de bloqueios\" para a aba de Alertas mostrar tudo que ele bloqueia.</p>"
                "<p><b>🔒 VPNs</b> — detecta ZeroTier, WireGuard, OpenVPN, Tailscale e "
                "outros túneis automaticamente.</p>"
                "<p><b>🔌 Conexões</b> — cada programa falando com a rede agora; linhas "
                "laranjas falam com a internet.</p>"
                "<p><b>🚨 Alertas de Invasão</b> — a parte mais importante! Tentativas "
                "bloqueadas com o <b>IP do atacante</b> (IPv4/IPv6), data/hora, "
                "protocolo, porta e <b>GeoIP</b> (bandeira, país, cidade, empresa). "
                "Filtre 🔎, exporte 📤, escolha o período 🗓️ (24h a 30 dias) e dê "
                "<b>dois cliques</b> em um alerta para a análise completa: zona do "
                "firewall, interface (veio pela VPN?), whois, DNS reverso, histórico "
                "do IP e comandos prontos.</p>"
                "<h3>🛡️ Ícone na bandeja</h3>"
                "<p>Ao fechar a janela você escolhe: minimizar para a bandeja do KDE "
                "ou sair (e pode mudar depois em ⚙️ Preferências). Na bandeja, o "
                "monitor continua de olho e notifica novas tentativas vindas da "
                "internet.</p>"
                "<h3>🎨 Temas e idioma</h3>"
                "<p>⚙️ Preferências → Tema: azul escuro, preto AMOLED ou claro verde "
                "openSUSE. Idioma: pt_BR / en_US.</p>"
                "<h3>🤔 Alguém está tentando me invadir?</h3>"
                "<p>Poucas tentativas por dia vindas da internet são normais (robôs "
                "varrem a internet o tempo todo) — o importante é que aparecem como "
                "<b>bloqueadas</b>. Preocupe-se se houver MUITAS tentativas do mesmo "
                "IP ou logins SSH falhando repetidamente.</p>")
        conteudo = QLabel(html)
        conteudo.setWordWrap(True)
        conteudo.setTextFormat(Qt.RichText)
        conteudo.setAlignment(Qt.AlignTop)
        conteudo.setMargin(14)
        w.setWidget(conteudo)
        return w

    # ---------------- bandeja ----------------

    def _criar_bandeja(self):
        if self.bandeja:
            return
        disponivel = QSystemTrayIcon.isSystemTrayAvailable()
        print(f"[bandeja] disponível: {disponivel}  "
              f"DBUS={os.environ.get('DBUS_SESSION_BUS_ADDRESS', '(vazio)')}",
              flush=True)
        if not disponivel:
            return
        self.bandeja = QSystemTrayIcon(icone_emoji("🛡️"), self)
        self._menu_bandeja = QMenu()
        self._menu_bandeja.addAction(tr("🪟 Mostrar / Esconder"),
                                     self._alternar_janela)
        self._menu_bandeja.addSeparator()
        self._menu_bandeja.addAction(tr("❌ Sair (parar de monitorar)"),
                                     self._sair)
        self.bandeja.setContextMenu(self._menu_bandeja)
        self.bandeja.setToolTip(APP_TITULO)
        self.bandeja.activated.connect(
            lambda motivo: self._alternar_janela()
            if motivo == QSystemTrayIcon.Trigger else None)
        self.bandeja.show()
        if getattr(self, "_timer_bandeja", None):
            self._timer_bandeja.stop()

    def _notificar(self, titulo, texto, urgencia="normal"):
        """Notificação integrada ao KDE (sem janela própria do Qt). Se o
        notify-send falhar, registra no log em vez de abrir balão fora do
        lugar."""
        if not notificar(titulo, texto, urgencia):
            print(f"[notificacao] falhou: {titulo} — {texto}", flush=True)

    # ---------------- atualizações rápidas ----------------

    def _atualizar_rapido(self):
        agora = psutil.net_io_counters(pernic=True)
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()

        taxas = {}
        if self._contadores_antigos:
            for nome, c in agora.items():
                antigo = self._contadores_antigos.get(nome)
                if antigo:
                    dt = INTERVALO_RAPIDO_MS / 1000
                    taxas[nome] = ((c.bytes_recv - antigo.bytes_recv) / dt,
                                   (c.bytes_sent - antigo.bytes_sent) / dt)
        self._contadores_antigos = agora

        linhas, cores = [], []
        for nome in sorted(agora):
            st = stats.get(nome)
            c = agora[nome]
            ipv4 = ipv6 = mac = "—"
            for a in addrs.get(nome, []):
                if a.family == socket.AF_INET:
                    ipv4 = a.address
                elif a.family == socket.AF_INET6:
                    ipv6 = a.address
                elif a.family == psutil.AF_LINK:
                    mac = a.address
            ligada = bool(st and st.isup)
            linhas.append([nome, tr("🟢 Ativa") if ligada else tr("🔴 Desligada"),
                           ipv4, ipv6, mac, humano(c.bytes_recv),
                           humano(c.bytes_sent),
                           f"{c.packets_recv:,} / {c.packets_sent:,}"])
            cores.append(None if ligada else TEMA["texto_sec"])
        preencher_tabela(self.tab_interfaces, linhas, cores)

        rx_total = sum(t[0] for t in taxas.values())
        tx_total = sum(t[1] for t in taxas.values())
        if taxas:
            self.grafico.adicionar(rx_total, tx_total)
        linhas = []
        for nome in sorted(agora):
            c = agora[nome]
            rx, tx = taxas.get(nome, (0, 0))
            linhas.append([nome, f"{humano(rx)}/s", f"{humano(tx)}/s",
                           humano(c.bytes_recv), humano(c.bytes_sent),
                           f"{c.errin + c.errout}", f"{c.dropin + c.dropout}"])
        preencher_tabela(self.tab_trafego, linhas)

        ativas = [n for n, s in stats.items() if s.isup and n != "lo"]
        self.cartao_placas.definir(f"{len(ativas)}\n" + ", ".join(ativas[:4]))
        self.cartao_trafego.definir(f"⬇️ {humano(rx_total)}/s\n⬆️ {humano(tx_total)}/s")
        tem_ip = any(
            a.family in (socket.AF_INET, socket.AF_INET6) and
            not a.address.startswith(("127.", "::1", "fe80"))
            for n in ativas for a in addrs.get(n, []))
        if tem_ip:
            self.cartao_internet.definir(tr("🟢 Conectado"), "#4caf50")
        else:
            self.cartao_internet.definir(tr("🔴 Sem conexão"), "#f44336")
        self.statusBar().showMessage(
            tr("🔄 Atualizado às {h}  |  ⬇️ {rx}/s  ⬆️ {tx}/s").format(
                h=f"{datetime.now():%H:%M:%S}",
                rx=humano(rx_total), tx=humano(tx_total)))
        self._atualizar_veredito()

    # ---------------- atualizações vindas do coletor ----------------

    def _atualizar_firewall(self, info):
        self._fw_info = info
        en = CONFIG.get("idioma") == "en_US"
        if info["ativo"]:
            self.cartao_firewall.definir(
                f"{tr('🟢 Ligado')}\n{tr('zona')}: {info['zona']}", "#4caf50")
            self.lbl_fw_estado.setText(
                tr("🟢 O firewall está LIGADO e protegendo seu computador."))
            log = info["log_negados"]
            if en:
                log_txt = ("🟢 on" if log not in ("off", "?")
                           else "🔴 off — click the button below to enable!")
                self.txt_firewall.setHtml(
                    f"<p><b>🏰 Default zone:</b> {info['zona']}</p>"
                    f"<p><b>🗺️ Active zones:</b><br><pre>{info['zonas_ativas'] or '—'}</pre></p>"
                    f"<p><b>🚪 Allowed services:</b> "
                    f"{', '.join(info['servicos']) or 'none'}</p>"
                    f"<p><b>🔓 Manually opened ports:</b> "
                    f"{', '.join(info['portas']) or 'none'}</p>"
                    f"<p><b>📝 Block logging (LogDenied):</b> {log_txt}</p>"
                    "<p>💡 <i>Every open service/port is a door other computers can "
                    "knock on. Fewer doors, safer computer.</i></p>")
            else:
                log_txt = ("🟢 ligado" if log not in ("off", "?")
                           else "🔴 desligado — clique no botão abaixo para ligar!")
                self.txt_firewall.setHtml(
                    f"<p><b>🏰 Zona padrão:</b> {info['zona']}</p>"
                    f"<p><b>🗺️ Zonas ativas:</b><br><pre>{info['zonas_ativas'] or '—'}</pre></p>"
                    f"<p><b>🚪 Serviços permitidos (portas abertas para):</b> "
                    f"{', '.join(info['servicos']) or 'nenhum'}</p>"
                    f"<p><b>🔓 Portas abertas manualmente:</b> "
                    f"{', '.join(info['portas']) or 'nenhuma'}</p>"
                    f"<p><b>📝 Registro de bloqueios (LogDenied):</b> {log_txt}</p>"
                    "<p>💡 <i>Cada serviço/porta aberto é uma \"porta\" pela qual outros "
                    "computadores podem falar com o seu. Quanto menos portas abertas, "
                    "mais seguro.</i></p>")
        else:
            self.cartao_firewall.definir(tr("🔴 DESLIGADO!"), "#f44336")
            self.lbl_fw_estado.setText(
                tr("🔴 ATENÇÃO: o firewall está DESLIGADO! Seu computador está sem o porteiro."))
            self.txt_firewall.setPlainText(
                "sudo systemctl enable --now firewalld\n")
        self._atualizar_veredito()

    def _atualizar_vpns(self, vpns):
        en = CONFIG.get("idioma") == "en_US"
        linhas, cores = [], []
        for v in vpns:
            linhas.append([v["tipo"], v["nome"],
                           tr("🟢 Conectada") if v["ativa"] else tr("🔴 Desconectada"),
                           ", ".join(v["ips"]) or "—", v["detalhe"] or "—"])
            cores.append("#4caf50" if v["ativa"] else TEMA["texto_sec"])
        preencher_tabela(self.tab_vpn, linhas, cores)
        conectadas = [v for v in vpns if v["ativa"]]
        if conectadas:
            nomes = ", ".join(v["tipo"] for v in conectadas)
            self.cartao_vpn.definir(f"🟢 {len(conectadas)}\n{nomes}", "#4caf50")
            self.lbl_vpn_dica.setText(
                "💡 A VPN is an extra door into your network — firewall alerts "
                "also cover VPN traffic." if en else
                "💡 Lembre-se: uma VPN é uma porta de entrada extra na sua rede. "
                "Os alertas do firewall também valem para o tráfego que chega pela VPN.")
        elif vpns:
            self.cartao_vpn.definir(tr("🟡 Instalada, desconectada"), TEMA["aviso"])
            self.lbl_vpn_dica.setText("")
        else:
            self.cartao_vpn.definir(tr("Nenhuma VPN detectada"))
            self.lbl_vpn_dica.setText(
                "No VPN interface found (zt*, wg*, tun*, tap*, tailscale*). "
                "Install ZeroTier or another VPN and it shows up here "
                "automatically." if en else
                "Nenhuma interface de VPN encontrada (zt*, wg*, tun*, tap*, "
                "tailscale*). Se você instalar o ZeroTier ou outra VPN, ela "
                "aparecerá aqui sozinha.")

    def _atualizar_conexoes(self, conexoes):
        en = CONFIG.get("idioma") == "en_US"
        linhas, cores = [], []
        externas = 0
        for c in conexoes:
            ext = tr("🟠 SIM") if c["externo"] else tr("🏠 não (rede local)")
            if c["externo"]:
                externas += 1
            linhas.append([c["proto"], c["estado"], c["local"], c["remoto"],
                           c["processo"] or "?", ext])
            cores.append("#ffb74d" if c["externo"] else None)
        preencher_tabela(self.tab_conexoes, linhas, cores)
        filtrar_tabela(self.tab_conexoes, self.ed_filtro_conexoes.text())
        if en:
            self.lbl_conexoes.setText(
                f"🔌 {len(conexoes)} active connections — {externas} talking to "
                "the internet (🟠 orange). Scan the \"Program\" column: do you "
                "recognize them all?")
        else:
            self.lbl_conexoes.setText(
                f"🔌 {len(conexoes)} conexões ativas agora — {externas} falando com a "
                "internet (🟠 laranja). Passe o olho na coluna \"Programa\": "
                "você reconhece todos?")

    def _geo_do_ip(self, alerta):
        """Texto da coluna GeoIP para um alerta (usa o cache)."""
        if not alerta["externo"]:
            return tr("🏠 rede local")
        if alerta["ip"] in self._geo_cache:
            return texto_geo(self._geo_cache[alerta["ip"]])
        return tr("⏳ descobrindo...")

    def _atualizar_alertas(self, alertas):
        self._alertas_atuais = alertas
        linhas, cores = [], []
        for a in alertas:
            linhas.append([a["quando"], tr(a["tipo"]), a["ip"],
                           self._geo_do_ip(a), a["proto"], a["porta"],
                           tr("6️⃣ sim") if a["ipv6"] else tr("4️⃣ não"),
                           tr("🌍 SIM — internet") if a["externo"]
                           else tr("🏠 rede local")])
            cores.append("#f44336" if a["externo"] else TEMA["aviso"])
        preencher_tabela(self.tab_alertas, linhas, cores, dados=alertas)
        filtrar_tabela(self.tab_alertas, self.ed_filtro_alertas.text())

        # descobre em segundo plano de onde vêm os IPs ainda desconhecidos
        pendentes = list(dict.fromkeys(
            a["ip"] for a in alertas
            if a["externo"] and a["ip"] not in self._geo_cache))
        if pendentes and self._geo_thread is None:
            self._geo_pendentes = pendentes
            self._geo_thread = TarefaObjeto(
                lambda: consultar_geoip_lote(pendentes), self)
            self._geo_thread.pronto.connect(self._geo_chegou)
            self._geo_thread.start()

        n = len(alertas)
        externos = sum(1 for a in alertas if a["externo"])

        # aviso quando chegam NOVAS tentativas vindas da internet
        if (self._externos_anteriores is not None
                and externos > self._externos_anteriores):
            novos = externos - self._externos_anteriores
            self._notificar(
                tr("🚨 Nova tentativa bloqueada!"),
                tr("{n} nova(s) tentativa(s) vinda(s) da internet foi(ram) "
                   "bloqueada(s). Abra a aba 🚨 Alertas para ver o IP.")
                .format(n=novos), "critical")
        self._externos_anteriores = externos

        if n == 0:
            self.cartao_alertas.definir(tr("🟢 Nenhum alerta"), "#4caf50")
        elif externos:
            self.cartao_alertas.definir(f"🔴 {n}\n🌍 {externos}", "#f44336")
        else:
            self.cartao_alertas.definir(f"🟡 {n}\n🏠", TEMA["aviso"])

        dicas = []
        fw = getattr(self, "_fw_info", None)
        if fw and fw["ativo"] and fw["log_negados"] in ("off", "?"):
            dicas.append(tr("⚠️ O registro de bloqueios do firewall está "
                            "DESLIGADO — a lista acima pode estar incompleta. "
                            "Vá na aba 🧱 Firewall e clique em "
                            "\"Ativar registro de bloqueios\"."))
        if n == 0:
            dicas.append(tr("🟢 Nenhuma tentativa de invasão registrada no "
                            "período escolhido. Tudo tranquilo!"))
        self.lbl_alertas_dica.setText("\n".join(dicas))
        self._atualizar_veredito()

    def _geo_chegou(self, dados):
        self._geo_cache.update(dados)
        for ip in self._geo_pendentes:
            self._geo_cache.setdefault(ip, None)  # falhou: não tenta de novo
        self._geo_pendentes = []
        self._geo_thread = None
        if self._alertas_atuais:
            self._atualizar_alertas(self._alertas_atuais)

    def _mudar_periodo(self):
        self._coletor.periodo = self.cb_periodo.currentData()
        self._externos_anteriores = None  # não notificar por mudança de período
        self._atualizar_titulo_alertas()
        self.pedir_coleta.emit()

    def _atualizar_veredito(self):
        fw = getattr(self, "_fw_info", None)
        alertas = self._alertas_atuais
        externos = sum(1 for a in alertas if a["externo"])
        if fw is not None and not fw["ativo"]:
            texto = tr("🔴 CUIDADO: seu firewall está DESLIGADO — ligue-o na "
                       "aba 🧱 Firewall!")
            cor = "#f44336"
        elif externos > 20:
            texto = tr("🔴 ATENÇÃO: {n} tentativas vindas da INTERNET foram "
                       "bloqueadas no período — veja a aba 🚨 Alertas!") \
                .format(n=externos)
            cor = "#f44336"
        elif externos > 0:
            texto = tr("🟡 Sua rede está protegida — o firewall bloqueou {n} "
                       "tentativa(s) vinda(s) da internet no período.") \
                .format(n=externos)
            cor = TEMA["aviso"]
        elif alertas:
            texto = tr("🟢 Tudo sob controle — só houve bloqueios de tráfego "
                       "da própria rede local.")
            cor = "#4caf50"
        else:
            texto = tr("🟢 Tudo tranquilo! Nenhuma ameaça detectada e o "
                       "firewall está de olho.")
            cor = "#4caf50"
        self.lbl_veredito.setText(texto)
        self._estilo_veredito(cor)
        if self.bandeja:
            self.bandeja.setToolTip(f"{APP_TITULO}\n{texto}")

    # ---------------- ações ----------------

    def _detalhar_alerta(self, item):
        base = self.tab_alertas.item(item.row(), 0)
        alerta = base.data(Qt.UserRole) if base else None
        if alerta:
            dlg = DialogoDetalheAlerta(alerta, self._alertas_atuais,
                                       self._geo_cache.get(alerta["ip"]), self)
            dlg.show()

    def _exportar_alertas(self):
        if not self._alertas_atuais:
            QMessageBox.information(self, tr("Nada para exportar"),
                                    tr("🟢 Não há alertas no período."))
            return
        uid, gid, home = usuario_real()
        padrao = os.path.join(
            home, f"alertas-rede-{datetime.now():%Y%m%d-%H%M}.csv")
        caminho, _ = QFileDialog.getSaveFileName(
            self, tr("📤 Exportar alertas"), padrao,
            tr("Planilha CSV (*.csv);;Texto simples (*.txt)"))
        if not caminho:
            return
        try:
            with open(caminho, "w", newline="", encoding="utf-8") as f:
                if caminho.endswith(".txt"):
                    f.write(f"Network Monitor — {datetime.now():%d/%m/%Y %H:%M}\n\n")
                    for a in self._alertas_atuais:
                        f.write(f"[{a['quando']}] {tr(a['tipo'])} — IP {a['ip']} "
                                f"({self._geo_do_ip(a)}; "
                                f"{a['proto']}/{a['porta']}, "
                                f"{'IPv6' if a['ipv6'] else 'IPv4'}, "
                                f"zona {a.get('zona', '?')}, "
                                f"iface {a.get('iface', '?')})\n")
                else:
                    esc = csv.writer(f)
                    esc.writerow(["data_hora", "tipo", "ip_origem",
                                  "origem_geoip", "protocolo", "porta",
                                  "zona_firewall", "interface",
                                  "ipv6", "vindo_da_internet"])
                    for a in self._alertas_atuais:
                        esc.writerow([a["quando"], tr(a["tipo"]), a["ip"],
                                      self._geo_do_ip(a),
                                      a["proto"], a["porta"],
                                      a.get("zona", "?"), a.get("iface", "?"),
                                      "sim" if a["ipv6"] else "nao",
                                      "sim" if a["externo"] else "nao"])
            if os.geteuid() == 0:
                os.chown(caminho, uid, gid)  # arquivo fica do usuário, não do root
            QMessageBox.information(
                self, tr("Exportado! ✅"),
                tr("{n} alerta(s) salvos em:\n{c}")
                .format(n=len(self._alertas_atuais), c=caminho))
        except OSError as e:
            QMessageBox.warning(self, tr("Erro ao exportar 😕"), str(e))

    def _alternar_janela(self):
        if self.isVisible():
            self.hide()
        else:
            self.showNormal()
            self.raise_()
            self.activateWindow()

    def _sair(self):
        self._saindo = True
        self.encerrar_coleta()
        QApplication.quit()

    def _ativar_log_firewall(self):
        resp = QMessageBox.question(
            self, "LogDenied",
            "Liga o LogDenied do firewalld (registra cada conexão bloqueada, "
            "para a aba 🚨 mostrar quem tentou entrar). Continuar?\n\n"
            "Enables firewalld LogDenied (records every blocked connection "
            "so the 🚨 tab can show who tried to get in). Continue?")
        if resp != QMessageBox.Yes:
            return
        if os.geteuid() == 0:
            ok, saida = rodar(["firewall-cmd", "--set-log-denied=all"], timeout=30)
        else:
            ok, saida = rodar(["pkexec", "firewall-cmd", "--set-log-denied=all"],
                              timeout=60)
        if ok:
            QMessageBox.information(self, "✅", "LogDenied: ON")
            self.pedir_coleta.emit()
        else:
            QMessageBox.warning(self, "😕",
                                f"{saida}\n\nsudo firewall-cmd --set-log-denied=all")

    def encerrar_coleta(self):
        self._timer_rapido.stop()
        self._timer_lento.stop()
        self._thread.quit()
        if not self._thread.wait(6000):
            self._thread.terminate()
            self._thread.wait(2000)

    def closeEvent(self, ev):
        # Comportamento configurável: perguntar / minimizar / sair
        if self.bandeja and not self._saindo:
            comportamento = CONFIG.get("ao_fechar", "perguntar")
            if comportamento == "perguntar":
                caixa = QMessageBox(self)
                caixa.setWindowTitle(tr("Fechar o Network Monitor?"))
                caixa.setText(tr("O que você quer fazer?"))
                caixa.setIcon(QMessageBox.Question)
                b_band = caixa.addButton(tr("🫥 Minimizar para a bandeja"),
                                         QMessageBox.AcceptRole)
                b_sair = caixa.addButton(tr("❌ Sair de vez"),
                                         QMessageBox.DestructiveRole)
                b_canc = caixa.addButton(tr("Cancelar"), QMessageBox.RejectRole)
                lembrar = QCheckBox(tr("Lembrar minha escolha (dá para mudar "
                                       "no menu ⚙️)"))
                caixa.setCheckBox(lembrar)
                caixa.exec()
                clicado = caixa.clickedButton()
                if clicado is b_canc:
                    ev.ignore()
                    return
                escolha = "bandeja" if clicado is b_band else "sair"
                if lembrar.isChecked():
                    self._mudar_fechar(escolha)
            else:
                escolha = comportamento
            if escolha == "bandeja":
                ev.ignore()
                self.hide()
                if not self._avisou_bandeja:
                    self._avisou_bandeja = True
                    self._notificar(
                        tr("🛡️ Continuo de olho na sua rede!"),
                        tr("A janela fechou, mas o monitor segue rodando na "
                           "bandeja. Clique no escudo para reabrir; para sair "
                           "use ❌ Sair."))
                return
            self._saindo = True
        self.encerrar_coleta()
        super().closeEvent(ev)
        QApplication.quit()


def main():
    global TEMA
    carregar_config()
    TEMA = TEMAS.get(CONFIG.get("tema"), TEMAS["escuro"])
    # Como root (via kdesu) sem DBus de sessão, usa o do usuário dono da
    # pasta — necessário para a bandeja do KDE e as notificações
    if os.geteuid() == 0 and not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        uid, _, _ = usuario_real()
        bus = f"/run/user/{uid}/bus"
        if os.path.exists(bus):
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    app = QApplication(sys.argv)
    app.setApplicationName("Network Monitor")
    app.setWindowIcon(icone_emoji("🛡️"))
    app.setQuitOnLastWindowClosed(False)  # viver na bandeja ao fechar a janela
    app.setStyleSheet(css_tema(TEMA))
    janela = JanelaPrincipal()
    app.aboutToQuit.connect(janela.encerrar_coleta)
    janela.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
