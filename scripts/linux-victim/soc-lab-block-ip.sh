#!/bin/bash
# /usr/local/bin/soc-lab-block-ip.sh on linux-victim - Playbook 1 containment.
# n8n runs: sudo -n /usr/local/bin/soc-lab-block-ip.sh <ip>
IP="$1"
ALLOWLIST="192.168.203.1 192.168.203.2 192.168.203.10 192.168.203.20"
LOGFILE="/var/log/soc-lab-active-response.log"

for allowed in $ALLOWLIST; do
    if [ "$IP" == "$allowed" ]; then
        echo "$(date) SAFEGUARD: Refused to block allow-listed IP $IP" >> "$LOGFILE"
        exit 1
    fi
done

if iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
    echo "$(date) ALREADY BLOCKED: $IP (no duplicate rule added)" >> "$LOGFILE"
    exit 0
fi

iptables -A INPUT -s "$IP" -j DROP
echo "$(date) BLOCKED: $IP via iptables DROP rule" >> "$LOGFILE"
exit 0
