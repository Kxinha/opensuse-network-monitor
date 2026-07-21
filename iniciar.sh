#!/bin/bash
# 🛡️ Inicia o Monitor de Rede
# Pede a senha de administrador UMA vez (janela do KDE, igual ao Partition
# Manager) e abre o app com acesso total para ler pacotes, journal e firewall.
cd "$(dirname "$0")" || exit 1

if [ "$(id -u)" -ne 0 ]; then
    # Prepara o ambiente ainda como usuário normal (dono correto dos arquivos)
    if [ ! -d .venv ]; then
        echo "📦 Primeira execução: criando ambiente e instalando dependências..."
        python3 -m venv .venv
        .venv/bin/pip install --quiet PySide6 psutil
    fi
    # Reabre este mesmo script como root, com janela de senha do KDE
    if command -v kdesu >/dev/null; then
        exec kdesu -c "$(pwd)/iniciar.sh"
    else
        exec pkexec env DISPLAY="$DISPLAY" XAUTHORITY="$XAUTHORITY" "$(pwd)/iniciar.sh"
    fi
fi

# --- daqui para baixo já estamos como root ---
# No Wayland, app gráfico como root precisa passar pelo XWayland (xcb)
if [ -n "$DISPLAY" ]; then
    export QT_QPA_PLATFORM=xcb
fi
# Conecta ao DBus da sessão do usuário dono da pasta: necessário para o
# ícone na bandeja do KDE e para as notificações funcionarem como root
UID_DONO=$(stat -c %u "$PWD")
if [ -z "$DBUS_SESSION_BUS_ADDRESS" ] && [ -S "/run/user/$UID_DONO/bus" ]; then
    export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_DONO/bus"
fi
LOG=/tmp/monitor-rede-ultimo-erro.log
echo "--- $(date) DISPLAY=$DISPLAY XAUTHORITY=$XAUTHORITY user=$(id -un) DBUS=$DBUS_SESSION_BUS_ADDRESS ---" >"$LOG"

# Instala a libgthread oficial se estiver faltando (evita crash do Qt)
if ! /sbin/ldconfig -p 2>/dev/null | grep -q "libgthread-2.0.so.0"; then
    echo "📦 Instalando biblioteca do sistema libgthread-2_0-0..." >>"$LOG"
    zypper --non-interactive install -y libgthread-2_0-0 >>"$LOG" 2>&1 || true
fi

.venv/bin/python monitor_rede.py "$@" >>"$LOG" 2>&1
codigo=$?
echo "saida com codigo: $codigo" >>"$LOG"
exit $codigo
