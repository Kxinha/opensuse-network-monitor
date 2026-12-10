# 🛡️ Network Monitor — End-to-End

An end-to-end network monitor for Linux with a Qt/KDE interface, built so that **anyone**, even people who know nothing about networking, can see in plain language (and emoji) whether everything is fine or someone is trying to get into their computer.

Firewall, network cards, VPNs, traffic, protocols, packets and intrusion attempts with the attacker's IP (IPv4 and IPv6), GeoIP and timestamp, all in one place. The interface is available in English and Brazilian Portuguese.

## Requirements 🚨

Network Monitor assumes openSUSE (or another Linux distro with systemd) running KDE Plasma. It was designed for openSUSE Tumbleweed/Leap with KDE, but it works elsewhere as long as the dependencies are installed.

Required:

- Linux with `systemd` (`journalctl` is the source of the alerts)
- Python 3.9 or newer
- `firewalld` (the blocks come from it)
- `journalctl` with access to the kernel log
- `ss` (iproute2) for active connections
- `kdesu` (or `pkexec`) to ask for the admin password ONCE at startup
- `notify-send` (libnotify) for KDE notifications
- `libgthread-2_0-0` (the launcher installs it if missing)
- PySide6 and psutil, installed automatically into an isolated `.venv` on first run; nothing touches the system Python

Optional (enable extra features):

- `whois`: IP owner lookup when you double-click an alert
- `zerotier-cli`: details of connected ZeroTier networks
- `wg` (wireguard-tools): WireGuard session details
- an internet connection: attacker GeoIP (flag, country, city, ISP)

Network Monitor **does not replace firewalld or SELinux, and it is not a firewall**. It is a visual tool to **monitor** your network end to end; blocking and protection are still done by firewalld and SELinux.

### Install (terminal)
```bash
git clone https://github.com/Kxinha/opensuse-network-monitor.git
cd opensuse-network-monitor
bash instalar.sh
monitor-rede
```

`instalar.sh` creates the `monitor-rede` command and a **Network Monitor 🛡️** entry in the KDE menu (no sudo; nothing outside your home except the link and the shortcut). On first launch, `iniciar.sh` creates the `.venv`, installs PySide6/psutil and, if needed, the official `libgthread` via zypper.

Update: open the **⚙️ Preferences** menu and press **⬆️ Check for updates**. When a new version is out, the app downloads it, checks its SHA256, installs it and opens again. It also looks once a day and notifies you.

Uninstall:

```bash
rm ~/.local/bin/monitor-rede ~/.local/share/applications/network-monitor.desktop
rm -rf opensuse-network-monitor
```

The admin password is requested **only once** at startup (KDE dialog, like Partition Manager). After that no password is asked: the monitor needs low-level access to read the kernel journal, firewalld and every process with open connections.

## Why it exists ❓

Every computer on the internet receives connection attempts all the time; bots scan the internet 24/7 looking for open ports. firewalld blocks them silently, but regular users never find out: the records are buried in the kernel journal in a format only technical people can read.

Network Monitor lets anyone answer, from a single screen:

- is my firewall on?
- did anyone try to get into my computer today? from where? which IP?
- did the attempt come from the internet, the local network or **through the VPN**?
- how much am I downloading and uploading right now?
- which programs are talking to the internet right now?

The goal is not to scare you or claim every blocked attempt is a targeted attack. It shows, visually and simply, what the firewall is already doing for you, and gives investigation tools to people who want to dig deeper.

## Features ❓

The home screen (🏠 Summary) shows a **plain-language verdict** with status cards:

* 🟢 **All clear**: firewall watching, no threats
* 🟡 **Your network is protected**: attempts from the internet were blocked
* 🔴 **Attention**: firewall off, or many external attempts

The other tabs:

* 🌐 list every interface (wired, Wi-Fi, virtual) with IPv4, IPv6, MAC, bytes and packets
* 📊 draw live traffic (download in green, upload in orange) with totals, errors and dropped packets per interface
* 🧱 show firewalld state: default zone, active zones, allowed services, open ports and LogDenied (with a button to enable it)
* 🔒 detect VPNs automatically: ZeroTier, WireGuard, OpenVPN, Tailscale, PPP, with status, IPs and network details
* 🔌 list every active connection with protocol, state, addresses and owning program, highlighting 🟠 the ones talking to the internet
* 🚨 show blocked access attempts with timestamp, type, attacker IP (IPv4/IPv6), **GeoIP** (flag, country, city, ISP), protocol and port
* 🗓️ let you pick the history window: 24 hours, 3, 7 or 30 days
* 🔍 double-click an alert for a full investigation: firewall zone, inbound interface (flags attempts that came **through the VPN**), destination IP, attacker source port, whois, reverse DNS, IP history and ready-to-copy commands
* 📤 export alerts to CSV or TXT
* 🔔 send KDE notifications when new attempts from the internet are blocked, even with the window closed
* 🛡️ keep monitoring from the system tray when the window is closed (minimize, quit or always ask)
* 🎨 three themes: dark blue, AMOLED black and openSUSE light green
* 🌐 two languages: English (en_US) and Portuguese (pt_BR)

## What it monitors ❓

* **firewalld**: every REJECT/DROP logged by the kernel becomes a readable alert, with zone and inbound interface
* **SSH**: failed login attempts with source IP
* **VPNs**: ZeroTier, WireGuard, OpenVPN, Tailscale; alerts say when an attempt came in through a VPN interface rather than the internet
* **IPv4 and IPv6**: always both; IPv6 attacks don't slip by
* **active connections**: every program with an open socket, so you can check you recognize everything talking to the network

## How it works ❓

1. the app starts with full access (password asked once via kdesu)
2. every 2 seconds: interfaces, addresses and traffic rates (psutil)
3. every 8 seconds: active connections (`ss`), VPNs and journal alerts
4. firewalld state is checked every cycle; details (zones, services, ports) every minute
5. alerts are parsed from the kernel journal (firewalld blocks) and the sshd journal (failed logins) for the selected period
6. external IPs go through batched GeoIP (ip-api.com, cached: each IP is looked up once, anonymously; only the IP is sent)
7. everything runs in separate threads, so the UI never freezes

New attempts from the internet trigger a native KDE notification. If firewalld's LogDenied is off, the app warns you and offers a button to turn it on.

## What each status means ❓

* 🟢 **All clear**: the firewall is on and there were no attempts from the internet in the period. Blocked traffic from your own LAN (printers, router, network discovery) is normal and doesn't turn the verdict red.
* 🟡 **Your network is protected**: there were attempts from the internet and all of them were **blocked**. That's the firewall doing its job; a few attempts per day are normal internet background noise.
* 🔴 **Attention**: either the firewall is off (turn it on!) or there were many external attempts. Open the 🚨 tab, sort by IP and double-click to investigate: if the same IP keeps hitting several ports, it may be worth blocking it in firewalld (the app shows the exact command; the decision is yours).

## Export and get help 🤖

The alerts tab has a **📤 Export (CSV/TXT)** button that writes a report with timestamp, type, source IP, GeoIP, protocol, port, firewall zone, interface and origin (internet or LAN), so you can keep a history, open it in a spreadsheet, paste it into an AI or send it to someone more experienced.

Each alert's detail view also has **📋 Copy commands**, with ready-made investigation commands (`ping`, `traceroute`, `whois`, `journalctl`) and the firewalld block rule for YOU to run if you decide to.

## Why openSUSE + KDE ❓

openSUSE with KDE ships a complete desktop with firewalld and journald integrated out of the box, exactly the data sources the monitor uses. KDE provides the tray, native notifications and kdesu, which let the monitor behave like a system application rather than a script.

It never takes control away from the user: it shows what is being monitored, where the data comes from (journal, firewalld, ss, psutil), what each alert means, and leaves every blocking action to you.

## What it does not do ❓

Network Monitor does not promise absolute security. It does not guarantee that:

* no attack will ever get through (blocking is done by firewalld/SELinux)
* an intruder who is already inside will be detected automatically
* GeoIP is exact (accuracy is city/ISP level, not street address)
* alerts will appear if firewalld's LogDenied is off
* encrypted traffic will be inspected (it does no DPI)

What it does is make visible, in real time and in plain language, what your firewall, interfaces, VPNs and connections are doing, with clear alerts about who tried to get in, from where and when.

## Philosophy 🛡️

**Your network doesn't have to be a black box.**

* simple for beginners (emoji, one-sentence verdict, built-in help)
* clear for intermediate users (tables, filters, export)
* useful for network people (zones, interfaces, whois, reverse DNS, source ports, GeoIP, ready-made commands)
* honest about what it monitors and what it can't see
* transparent: it only monitors and never blocks anything by itself

If everything is fine, it shows green. If the firewall blocked outsiders, it shows yellow and tells you who. If something needs your attention, it shows red and explains what to do.
