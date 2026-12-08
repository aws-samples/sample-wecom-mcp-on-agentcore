#!/usr/bin/env bash
# Probe whether each stored credential is still valid.
#
# Background: every WeCom authorization creates a new bot. The question is whether the old bot's
# credentials still work, which decides whether the design "reuse the old credentials when the
# same person authorizes again" is viable.
# The probe uses the read-only contact.users.search; errcode=853005 means cli token invalid.
#
# Usage: bash scripts/probe-creds.sh <base-url> <region>
set -u
B="$1"; REGION="$2"
cd "$(dirname "$0")/.."

USERS=$(node scripts/mint-token.js --list --region "$REGION" 2>/dev/null \
  | grep -oE 'u_[0-9a-f]{32}')

for u in $USERS; do
  node scripts/mint-token.js --user "$u" --region "$REGION" --out /tmp/probe.tok >/dev/null 2>&1
  R=$(curl -s --max-time 90 -X POST "$B/mcp" \
        -H "authorization: $(cat /tmp/probe.tok)" \
        -H 'content-type: application/json' \
        -H 'accept: application/json, text/event-stream' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wecom_contact_users_search","arguments":{"keyword":"__wecom_mcp_identity_probe__"}}}' \
      | grep '^data: ' | sed 's/^data: //')
  echo "$R" | REF="${u:0:14}" python3 tools/classify-probe.py
done
rm -f /tmp/probe.tok
