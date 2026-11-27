#!/usr/bin/env python3
"""Fail closed: check actual boot container, embedded init and disabled DT nodes."""
from pathlib import Path
import hashlib
import lzma
import struct
import subprocess
import sys
import tempfile
import zlib

image = Path(sys.argv[1])
expected_init = Path(sys.argv[2]).read_bytes()
b = image.read_bytes()
assert b[:8] == b"ANDROID!", "Not Android boot image"
ks, _, rs = struct.unpack_from("<III", b, 8)
page = struct.unpack_from("<I", b, 36)[0]
assert page in (2048, 4096, 8192, 16384) and rs == 0
assert 0 < ks <= len(b) - page
cmd = b[64:576].split(b"\0", 1)[0].decode("ascii")
assert "rdinit=/init" in cmd.split() and "mmcblk" not in cmd and "root=" not in cmd
d = zlib.decompressobj(31)
kernel = d.decompress(b[page:page+ks])
dtb = d.unused_data
assert d.eof and dtb[:4] == b"\xd0\x0d\xfe\xed", "Missing appended DTB"
total = struct.unpack_from(">I", dtb, 4)[0]
assert 40 <= total <= len(dtb)
assert kernel[56:60] == b"ARM\x64", "Unexpected arm64 kernel header"

def cpio_init(raw):
    pos = 0
    while pos + 110 <= len(raw):
        if raw[pos:pos+6] not in (b"070701", b"070702"):
            return None
        h = raw[pos+6:pos+110]
        mode = int(h[8:16], 16)
        size = int(h[48:56], 16)
        namesize = int(h[88:96], 16)
        start = pos + 110
        name = raw[start:start+namesize].rstrip(b"\0")
        data = (start+namesize+3)&~3
        if name == b"TRAILER!!!":
            return None
        if name.lstrip(b"./") == b"init":
            return raw[data:data+size] if mode & 0o111 else None
        pos = (data+size+3)&~3

# The configured XZ cpio is embedded in the decompressed arm64 kernel.
magic = b"\xfd7zXZ\x00"
idx = kernel.find(magic)
found = False
while idx >= 0:
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256*1024*1024)
        raw = dec.decompress(kernel[idx:], max_length=300*1024*1024)
        if dec.eof and cpio_init(raw) == expected_init:
            found = True
            break
    except (lzma.LZMAError, ValueError):
        pass
    idx = kernel.find(magic, idx+len(magic))
assert found, "Exact executable diagnostic /init not found in embedded cpio"

with tempfile.TemporaryDirectory() as td:
    f = Path(td) / "board.dtb"
    f.write_bytes(dtb[:total])
    def get(*args):
        return subprocess.check_output(["fdtget", *args], text=True).strip()
    assert "mf601slt,generic" in get("-t", "s", str(f), "/", "compatible").split()
    def walk(path):
        yield path
        for name in get("-l", str(f), path).splitlines():
            yield from walk(path.rstrip("/") + "/" + name)
    nodes = list(walk("/"))
    for basename in ("mmc@7824900", "mmc@7864900", "remoteproc@4080000",
                     "remoteproc@a204000", "leds", "gpio-keys"):
        matches = [n for n in nodes if n.rsplit("/", 1)[-1] == basename]
        assert len(matches) == 1, (basename, matches)
        assert get("-t", "s", str(f), matches[0], "status") == "disabled", matches[0]

print("PASS: boot header, RAM-only command line, arm64 Image, exact executable /init, DTB storage/radio/GPIO guards")
print("Bytes:", len(b))
print("SHA256:", hashlib.sha256(b).hexdigest())
print("NOT DEVICE-TESTED. NO FLASH. A compatible launch method has not been proven.")
if len(b) > 16*1024*1024:
    print("Image exceeds the 16 MiB stock boot/recovery partition. Do not write it there.")
