#!/bin/bash
# One laptop acting as two: a pretend "attacker" computer inside this Linux (or WSL) system.
#
#   sudo bash attack_lab/one_laptop_lab.sh up       make the pretend attacker (10.99.0.2)
#   sudo bash attack_lab/one_laptop_lab.sh attack   attacker guesses passwords + scans ports
#   sudo bash attack_lab/one_laptop_lab.sh check    can the attacker still reach us?
#   sudo bash attack_lab/one_laptop_lab.sh down     delete everything (pretend computer + blocks)
#
# Only for YOUR OWN laptop (never a shared or college machine): it needs admin rights and,
# with --enforce, changes this laptop's firewall. "down" undoes all of it; a restart does too.
#
# This laptop (the guard) is 10.99.0.1 on a private cable "g0"; the attacker is 10.99.0.2.
# Nothing here touches Wi-Fi or any real network.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
NS=attacker

need_root() { [ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }; }

case "${1:-}" in
up)
    need_root
    ip netns list | grep -qw "$NS" && { echo "Already up."; exit 0; }
    ip netns add "$NS"
    ip link add g0 type veth peer name a0
    ip link set a0 netns "$NS"
    ip addr add 10.99.0.1/24 dev g0
    ip link set g0 up
    ip netns exec "$NS" ip addr add 10.99.0.2/24 dev a0
    ip netns exec "$NS" ip link set a0 up
    ip netns exec "$NS" ip link set lo up
    echo "Pretend attacker ready: 10.99.0.2 (this laptop is 10.99.0.1 on cable g0)."
    ip netns exec "$NS" ping -c 1 -W 1 10.99.0.1 >/dev/null && echo "Cable works."
    ;;
attack)
    need_root
    echo "1) Port scan: 200 ports"
    ip netns exec "$NS" "$PY" - <<'EOF'
import socket
for port in range(1, 201):
    s = socket.socket(); s.settimeout(0.05)
    try: s.connect(("10.99.0.1", port))
    except OSError: pass
    finally: s.close()
EOF
    sleep 5
    echo "2) Password guessing: 60 tries"
    ip netns exec "$NS" "$PY" demo/password_guesser.py http://10.99.0.1:8080 --tries 60 --delay 0.2 || true
    ;;
check)
    need_root
    if ip netns exec "$NS" "$PY" -c "import urllib.request; urllib.request.urlopen('http://10.99.0.1:8080/', timeout=3)" 2>/dev/null; then
        echo "Attacker CAN still reach the site (not blocked)."
    else
        echo "Attacker CANNOT reach the site: the block works."
    fi
    ;;
down)
    need_root
    "$PY" responder.py --enforce off 2>/dev/null || true
    nft delete table inet ai_guard 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    ip link del g0 2>/dev/null || true
    echo "Removed the pretend attacker and every block. The laptop is back to normal."
    ;;
*)
    sed -n '2,13p' "$0"
    ;;
esac
