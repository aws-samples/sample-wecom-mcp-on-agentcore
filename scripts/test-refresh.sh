#!/usr/bin/env bash
# End-to-end test of the refresh_token grant type.
#
# Runs the full sequence: authorization code → token pair → renew with refresh → new access token
# can call MCP → replaying the old refresh token must be rejected.
# Requires a userId that **already has WeCom credentials** (the authorization code branch does not
# check credentials, but the refresh branch does).
#
# Usage: bash scripts/test-refresh.sh <base-url> <userId> <aws-cli> <region>
set -u

B="$1"; USER_ID="$2"; AWSC="$3"; REGION="$4"
CB="http://127.0.0.1:9000/cb"
# Example pair from RFC 7636 Appendix B. The verifier is known, which makes PKCE easy to construct
VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
FLOW="reftest$(date +%s)"

jqf() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$1',''))"; }

echo "① Register a DCR client"
CID=$(curl -s --max-time 30 -X POST "$B/register" -H 'content-type: application/json' \
  -d "{\"redirect_uris\":[\"$CB\"]}" | jqf client_id)
[ -n "$CID" ] || { echo "  ✗ Registration failed"; exit 1; }
echo "  client_id ${CID:0:24}…"

echo "② Write a test flow record (pointing to a user with existing credentials)"
cat > /tmp/reflow.json <<JSON
{
  "flowId":          { "S": "$FLOW" },
  "userId":          { "S": "$USER_ID" },
  "redirectUri":     { "S": "$CB" },
  "clientState":     { "S": "refresh-e2e" },
  "codeChallenge":   { "S": "$CHALLENGE" },
  "containerSession":{ "S": "" },
  "ttl":             { "N": "$(( $(date +%s) + 300 ))" }
}
JSON
"$AWSC" dynamodb put-item --table-name wecom-mcp-auth-flows --region "$REGION" \
  --item file:///tmp/reflow.json || exit 1
echo "  flowId $FLOW"

echo "③ Claim the authorization code"
CODE=$(curl -s --max-time 60 "$B/authorize/status?flow=$FLOW" \
  | python3 -c "import json,sys,urllib.parse as up; d=json.load(sys.stdin); r=d.get('redirect',''); print(up.parse_qs(up.urlparse(r).query).get('code',[''])[0])")
[ -n "$CODE" ] || { echo "  ✗ No code received"; exit 1; }
echo "  code ${CODE:0:12}…"

echo "④ Exchange the authorization code for a token pair"
R1=$(curl -s --max-time 30 -X POST "$B/token" \
  -d "grant_type=authorization_code&code=$CODE&client_id=$CID&code_verifier=$VERIFIER&redirect_uri=$CB")
A1=$(echo "$R1" | jqf access_token); RT1=$(echo "$R1" | jqf refresh_token)
echo "  access  ${A1:0:16}…"
echo "  refresh ${RT1:0:16}…"
[ -n "$RT1" ] || { echo "  ✗ No refresh_token issued"; echo "  $R1"; exit 1; }

echo "⑤ Renew with the refresh token"
R2=$(curl -s --max-time 30 -X POST "$B/token" \
  -d "grant_type=refresh_token&refresh_token=$RT1&client_id=$CID")
A2=$(echo "$R2" | jqf access_token); RT2=$(echo "$R2" | jqf refresh_token)
[ -n "$A2" ] || { echo "  ✗ Renewal failed: $R2"; exit 1; }
echo "  new access  ${A2:0:16}…"
echo "  new refresh ${RT2:0:16}…"
[ "$RT1" != "$RT2" ] && echo "  ✓ refresh token rotated" || echo "  ✗ refresh token unchanged, rotation is broken"

echo "⑥ Can the new access token call MCP?"
N=$(curl -s --max-time 90 -X POST "$B/mcp" -H "authorization: Bearer $A2" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | grep '^data: ' | sed 's/^data: //' \
  | python3 -c "import json,sys; print(len(json.load(sys.stdin)['result']['tools']))" 2>/dev/null)
[ "${N:-0}" -gt 0 ] && echo "  ✓ tool count $N" || echo "  ✗ call failed"

echo "⑦ Replay the rotated old refresh token (must be rejected and revoke the token family)"
E=$(echo "$(curl -s --max-time 30 -X POST "$B/token" \
  -d "grant_type=refresh_token&refresh_token=$RT1&client_id=$CID")" | jqf error_description)
[ "$E" = "token_reuse_detected" ] && echo "  ✓ detected as replay" || echo "  ✗ expected token_reuse_detected, got '$E'"

echo "⑧ The family is revoked, so the new refresh token must also be invalid"
E2=$(echo "$(curl -s --max-time 30 -X POST "$B/token" \
  -d "grant_type=refresh_token&refresh_token=$RT2&client_id=$CID")" | jqf error_description)
[ "$E2" = "revoked" ] && echo "  ✓ revoked" || echo "  ✗ expected revoked, got '$E2'"

rm -f /tmp/reflow.json
