#!/bin/bash
# PB-3 step 3.6: add a MALICIOUS domain (and the reported host) to the Wazuh phishing blocklist.
# Called by n8n (user socbot) via: sudo -n /usr/local/sbin/soc-blocklist-add.sh <domain> <host> <ticket>
# Only edits the list file. The new entries become active after an approved manager reload (soc-blocklist-apply.sh).
set -u
LIST="/var/ossec/etc/lists/soc-phishing-domains"
LOG="/var/log/soc-lab-blocklist.log"
# Never blocklist our own (allow-listed) domains or shared hosting (defence in depth: n8n checks this too)
PROTECTED="your-company.example appspot.com github.io blogspot.com googleusercontent.com sharepoint.com herokuapp.com azurewebsites.net cloudfront.net web.app firebaseapp.com netlify.app pages.dev"

log() { echo "$(date '+%F %T') $1" >> "$LOG"; echo "$1"; }

DOMAIN="$(echo "${1:-}" | tr 'A-Z' 'a-z')"
HOST="$(echo "${2:-}" | tr 'A-Z' 'a-z')"
TICKET="${3:-}"

valid_name() { [[ ${#1} -le 253 && "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; }
protected() { for p in $PROTECTED; do [[ "$1" == "$p" || "$1" == *".$p" ]] && return 0; done; return 1; }

valid_name "$DOMAIN" || { log "REFUSED: invalid domain '$DOMAIN'"; exit 2; }
[[ "$TICKET" =~ ^INC[0-9]{7}$ ]] || { log "REFUSED: invalid ticket '$TICKET' for $DOMAIN"; exit 2; }
protected "$DOMAIN" && { log "REFUSED: $DOMAIN is allow-listed or shared hosting"; exit 3; }

KEYS="$DOMAIN"
# the reported host is added too (CDB lookups match exact names), only if it belongs to the domain
if [[ -n "$HOST" && "$HOST" != "$DOMAIN" ]]; then
  if valid_name "$HOST" && [[ "$HOST" == *".$DOMAIN" ]]; then KEYS="$KEYS $HOST"
  else log "IGNORED host '$HOST' (not a valid name under $DOMAIN)"; fi
fi

exec 9>>"$LIST"          # lock the list so two runs cannot write at the same time
flock -w 10 9 || { log "ERROR: list is locked"; exit 4; }
for k in $KEYS; do
  if grep -q "^${k//./\\.}:" "$LIST"; then log "ALREADY LISTED: $k"
  else echo "$k:PB3-$TICKET" >> "$LIST"; log "ADDED: $k (PB3-$TICKET) - pending approved reload"; fi
done
exit 0
