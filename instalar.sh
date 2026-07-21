#!/bin/bash
# 🛡️ Network Monitor — instalador pós-clone
# Cria o comando `monitor-rede` e o atalho no menu do KDE, com os caminhos
# corretos da SUA máquina (rode de dentro da pasta clonada, sem sudo).
set -e
cd "$(dirname "$0")"
PASTA="$(pwd)"

echo "📦 Instalando o Network Monitor a partir de: $PASTA"

# garante permissão de execução (uploads pela web do GitHub perdem o +x)
chmod +x iniciar.sh instalar.sh monitor_rede.py 2>/dev/null || true

# comando de terminal
mkdir -p "$HOME/.local/bin"
ln -sf "$PASTA/iniciar.sh" "$HOME/.local/bin/monitor-rede"
echo "✅ Comando criado: monitor-rede"

# atalho no menu do KDE (gera com o caminho real desta máquina)
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/network-monitor.desktop" <<FIM
[Desktop Entry]
Type=Application
Name=Network Monitor 🛡️
Comment=End-to-end network monitor: firewall, VPNs, traffic and intrusion alerts
Comment[pt_BR]=Monitor de rede ponta-a-ponta: firewall, VPNs, tráfego e alertas de invasão
Exec=$PASTA/iniciar.sh
Icon=preferences-system-network
Terminal=false
Categories=Network;Monitor;Qt;KDE;
FIM
echo "✅ Atalho criado no menu do KDE: Network Monitor 🛡️"

echo ""
echo "🚀 Pronto! Abra com:  monitor-rede"
echo "   (a primeira execução instala as dependências e pede a senha uma vez)"
