"""Classify the result of one MCP tool call: credential valid / invalid (with errcode).

Reads the JSON of an SSE data frame from stdin; the REF environment variable labels which credential it is.
It is a separate file rather than an inline python -c because quotes get swallowed when embedded in bash.
"""
import json
import os
import re
import sys

ref = os.environ.get('REF', '?')

try:
    d = json.load(sys.stdin)
except Exception:
    print(f'  {ref}…  ? Could not parse response')
    sys.exit(0)

if d.get('error'):
    print(f'  {ref}…  ? Protocol-level error {json.dumps(d["error"], ensure_ascii=False)[:80]}')
    sys.exit(0)

r = d.get('result', {})
items = r.get('content') or [{}]
txt = items[0].get('text', '')

if not r.get('isError'):
    meta = (r.get('_meta') or {}).get('wecom_identity') or {}
    bot = meta.get('bot_id') or '?'
    who = meta.get('authorized_user_id') or '?'
    print(f'  {ref}…  ✓ valid     bot={bot}  authorized_by={who}')
else:
    m = re.search(r'errcode\\?":\s*(\d+)', txt)
    code = m.group(1) if m else '?'
    print(f'  {ref}…  ✗ invalid   errcode={code}')
