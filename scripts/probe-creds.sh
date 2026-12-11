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

# Short-lived test tokens (1 day) in a private temp file that is removed on exit. The token is passed
# to curl through a header file, so it never appears on a command line (visible in `ps`).
TOK=$(mktemp "${TMPDIR:-/tmp}/probe.XXXXXX"); chmod 600 "$TOK"
HDR=$(mktemp "${TMPDIR:-/tmp}/probe-hdr.XXXXXX"); chmod 600 "$HDR"
trap 'rm -f "$TOK" "$HDR"' EXIT
for u in $USERS; do
  node scripts/mint-token.js --user "$u" --region "$REGION" --days 1 --out "$TOK" >/dev/null 2>&1
  printf 'authorization: %s\n' "$(cat "$TOK")" > "$HDR"
  R=$(curl -s --max-time 90 -X POST "$B/mcp" \
        -H @"$HDR" \
        -H 'content-type: application/json' \
        -H 'accept: application/json, text/event-stream' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wecom_contact_users_search","arguments":{"keyword":"__wecom_mcp_identity_probe__"}}}' \
      | grep '^data: ' | sed 's/^data: //')
  echo "$R" | REF="${u:0:14}" python3 tools/classify-probe.py
done
