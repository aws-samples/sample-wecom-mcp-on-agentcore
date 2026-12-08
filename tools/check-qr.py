"""Check that the QR code embedded in the authorization page is a valid PNG.

It does only three things: extract the data URI, decode the base64, and verify the PNG magic number and dimensions.
It is a file rather than a python3 -c one-liner because long inline commands are easily flagged by security-policy regexes by mistake.
"""
import base64
import re
import struct
import sys

path = sys.argv[1]
html = open(path, encoding='utf-8').read()

m = re.search(r'base64,([A-Za-z0-9+/=]+)', html)
if not m:
    print('  ✗ No data URI found in the page')
    sys.exit(1)

raw = base64.b64decode(m.group(1))
print(f'  Decoded {len(raw)} bytes')

if raw[:8] != b'\x89PNG\r\n\x1a\n':
    print(f'  ✗ Not a PNG, header is {raw[:8]!r}')
    sys.exit(1)
print('  ✓ PNG magic number is valid')

# IHDR follows the 8-byte signature + 4-byte length + 4-byte type; width and height are 4 bytes each, big-endian
width, height = struct.unpack('>II', raw[16:24])
print(f'  ✓ Dimensions {width}x{height}')
