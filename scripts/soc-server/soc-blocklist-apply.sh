#!/bin/bash
# PB-3 step 3.6: activate the phishing blocklist after an analyst approved it.
# Called by the n8n approval workflow (user socbot): sudo -n /usr/local/sbin/soc-blocklist-apply.sh "<approver>" <ticket>
# Tests the whole Wazuh configuration first; restarts the manager only if the test passes.
set -u
LOG=/var/log/soc-lab-blocklist.log
log() { echo "$(date '+%F %T') $1" >> "$LOG"; echo "$1"; }

APPROVER="${1:-}"
TICKET="${2:-}"
[[ "$APPROVER" =~ ^[A-Za-z][A-Za-z\ .-]{1,39}$ ]] || { log "REFUSED: invalid approver name"; exit 2; }
[[ "$TICKET" =~ ^INC[0-9]{7}$ ]] || { log "REFUSED: invalid ticket '$TICKET'"; exit 2; }

if ! /var/ossec/bin/wazuh-analysisd -t > /dev/null 2>&1; then
  log "TEST FAILED: configuration error, manager NOT restarted (approver $APPROVER, $TICKET)"; exit 5
fi
systemctl restart wazuh-manager
sleep 15
if systemctl is-active --quiet wazuh-manager; then
  log "APPLIED: manager reloaded, blocklist active (approved by $APPROVER for $TICKET)"; exit 0
else
  log "ERROR: manager not active after restart (approved by $APPROVER for $TICKET)"; exit 6
fi
