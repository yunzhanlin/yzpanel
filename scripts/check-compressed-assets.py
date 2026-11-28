#!/usr/bin/env python3
"""Verify that the protected HTTP entry delivers compressed frontend assets."""

import gzip
import json
import pathlib
import re
import urllib.error
import urllib.parse
import urllib.request


entry = json.loads(pathlib.Path("/etc/panel/first-login.json").read_text())["entry"]
base = "http://127.0.0.1:27727/" + entry + "/"
with urllib.request.urlopen(base, timeout=10) as response:
    html = response.read().decode()
match = re.search(r'src="([^"]+\.js)"', html)
assert match, "frontend script missing"
asset = urllib.parse.urljoin(base, match.group(1))


def fetch(encoding):
    request = urllib.request.Request(asset, headers={"Accept-Encoding": encoding})
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.status, response.headers, response.read()


status, headers, compressed = fetch("gzip")
plain_status, plain_headers, plain = fetch("identity")
assert status == plain_status == 200
assert headers.get("Content-Encoding") == "gzip"
assert "Accept-Encoding" in headers.get("Vary", "")
assert "immutable" in headers.get("Cache-Control", "")
assert plain_headers.get("Content-Encoding") is None
assert gzip.decompress(compressed) == plain
assert len(compressed) < len(plain) // 2

try:
    urllib.request.urlopen("http://127.0.0.1:27727/assets/" + pathlib.PurePosixPath(asset).name, timeout=5)
    raise AssertionError("asset was accessible without the security entry")
except urllib.error.HTTPError as error:
    assert error.code == 404

print(f"compressed_asset=ok plain_bytes={len(plain)} gzip_bytes={len(compressed)} bare_asset=404")
