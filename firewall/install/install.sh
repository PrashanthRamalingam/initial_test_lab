#!/bin/sh
# ZoneGate installer for Debian and Ubuntu.
#   sudo sh install/install.sh            install or upgrade
#   sudo sh install/install.sh --remove   stop and remove (keeps /var/lib/zonegate)
#   sudo sh install/install.sh --no-os-updates
#                                         do not switch on automatic operating
#                                         system security updates
set -eu

APP=/opt/zonegate
DATA=/var/lib/zonegate
UNIT=/etc/systemd/system/zonegate.service
SRC=$(cd "$(dirname "$0")/.." && pwd)

[ "$(id -u)" = 0 ] || { echo "Run this as root (sudo)." >&2; exit 1; }
has_systemd() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }

if [ "${1:-}" = "--remove" ]; then
    if has_systemd; then systemctl disable --now zonegate 2>/dev/null || true; fi
    rm -f "$UNIT"
    [ -d "$APP" ] && (cd "$APP" && python3 -m zonegate flush) 2>/dev/null || true
    # Give the network ports back to the operating system.
    if [ -f /etc/NetworkManager/conf.d/90-firewall-manager.conf ]; then
        rm -f /etc/NetworkManager/conf.d/90-firewall-manager.conf
        if has_systemd; then systemctl reload NetworkManager 2>/dev/null || true; fi
    fi
    if [ -f /etc/systemd/network/05-firewall-manager.network ]; then
        rm -f /etc/systemd/network/05-firewall-manager.network
        if has_systemd; then networkctl reload 2>/dev/null || true; fi
    fi
    rm -rf "$APP"
    echo "ZoneGate removed. Your configuration is still in $DATA; delete it by hand if you no longer need it."
    exit 0
fi

command -v apt-get >/dev/null 2>&1 || { echo "This installer supports Debian and Ubuntu (apt)." >&2; exit 1; }

echo "Installing required packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# dnsmasq-base ships the program without its own system service, which would
# otherwise fight ZoneGate for the DHCP and DNS ports.
apt-get install -y -qq python3 nftables iproute2 openssl dnsmasq-base wireguard-tools qrencode >/dev/null

# Intrusion prevention uses the Suricata inspection engine.  The firewall
# manager runs and configures it, so the package's own service is switched
# off, and the engine gets an account of its own with no other rights.
had_engine=no
command -v suricata >/dev/null 2>&1 && had_engine=yes
if apt-get install -y -qq suricata >/dev/null 2>&1; then
    if [ "$had_engine" = no ] && has_systemd; then systemctl disable --now suricata >/dev/null 2>&1 || true; fi
    id zgips >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin zgips
else
    echo "WARNING: could not install suricata; intrusion prevention will not be available."
fi

# Interfaces the firewall configures itself: a DHCP client for a provider
# that hands out the address, and PPPoE for one that wants a user name.
apt-get install -y -qq udhcpc >/dev/null 2>&1 || echo "WARNING: could not install udhcpc; automatic (DHCP) addresses on the firewall's own ports will not be available."
apt-get install -y -qq ppp >/dev/null 2>&1 || echo "WARNING: could not install ppp; PPPoE internet connections will not be available."

echo "Installing ZoneGate to $APP..."
rm -rf "$APP.new"
mkdir -p "$APP.new" "$DATA"
cp -r "$SRC/zonegate" "$SRC/install" "$SRC/README.md" "$APP.new/"
find "$APP.new" -name __pycache__ -type d -prune -exec rm -rf {} +
rm -rf "$APP"
mv "$APP.new" "$APP"
chmod 700 "$DATA"

# A firewall must not run an operating system with known holes, so security
# updates for the system itself are switched on unless you opt out.
if [ "${1:-}" != "--no-os-updates" ]; then
    if apt-get install -y -qq unattended-upgrades >/dev/null 2>&1; then
        cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
        echo "Automatic operating system security updates are on."
    else
        echo "WARNING: could not install unattended-upgrades; keep the operating system updated yourself."
    fi
fi

for other in ufw firewalld; do
    if has_systemd && systemctl is-active --quiet "$other" 2>/dev/null; then
        echo "WARNING: $other is running. Two firewall managers on one machine conflict; disable it with: systemctl disable --now $other"
    fi
done

if has_systemd; then
    cp "$APP/install/zonegate.service" "$UNIT"
    systemctl daemon-reload
    systemctl enable zonegate >/dev/null 2>&1
    first=no
    [ -f "$DATA/users.json" ] || first=yes
    systemctl restart zonegate
    # The very first start creates the administrator and prints a password.
    # A small machine needs some seconds for that, so wait for the line.
    line=""
    tries=0
    while [ "$tries" -lt 40 ]; do
        sleep 1
        tries=$((tries + 1))
        if [ "$first" = yes ]; then
            line=$(journalctl -u zonegate -n 40 --no-pager -o cat 2>/dev/null | grep -F "password:" | tail -1 || true)
            [ -z "$line" ] || break
        elif [ "$tries" -ge 3 ]; then
            break
        fi
    done
    echo
    if systemctl is-active --quiet zonegate; then
        echo "ZoneGate is running and will start at boot."
        echo "Open https://<this machine's address>:8443/ in a browser."
    else
        echo "WARNING: the service did not start. Look at: journalctl -u zonegate -n 50"
    fi
    if [ -n "$line" ]; then
        echo "$line"
        echo "(This password is shown once. It is also in: journalctl -u zonegate)"
    elif [ "$first" = yes ]; then
        echo "The first admin password is printed when the service has started: journalctl -u zonegate | grep password"
    fi
else
    echo
    echo "Installed. This system has no systemd, so start it yourself:"
    echo "  sh $APP/install/launch.sh"
fi
