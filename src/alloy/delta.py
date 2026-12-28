"""Patches between two versions of a file ("deltas"), used by the server to build them and by alloyctl to apply them.

Release files are nearly always archives, and compression hides what two versions have in common: one changed byte
changes everything after it. So a delta works on the *unpacked* form of both files. Every deflate stream in a zip or
gzip file is replaced by its contents, everything else (headers, names, uncompressed files) stays as it is, and the
new unpacked form is compressed with zstd using the old one as its dictionary. Applying a delta reverses that: unpack
the old file, decode the new unpacked form, and deflate each stream again.

Deflating again must give the original bytes, or the result would not match the signed SHA-256. The builder only
unpacks streams it could reproduce with zlib, and records the settings. Other zlib implementations (zlib-ng, for
one) compress differently, so a delta also carries a fingerprint of the builder's zlib for each setting it needs,
and `check` lets a client find out before unpacking anything. Whatever happens, the caller compares the result with the hash from
the signed manifest, so a delta itself needs no signature: a bad one is a failed download, never a bad file.

Layout: MAGIC, 4-byte big-endian header length, zlib-compressed JSON header, then one zstd frame::

    {"base":   {"sha256", "size", "unpacked", "streams": [[gap, packed, unpacked, level, mem], ...]},
     "target": {the same},
     "zlib":   {"6,8": fingerprint, ...}}

A stream entry says: copy `gap` bytes as they are, then comes a deflate stream of `packed` bytes that holds `unpacked`
bytes. Bytes after the last stream are copied as they are.
"""

from __future__ import annotations

import hashlib
import io
import json
import mmap
import tempfile
import zipfile
import zlib
from typing import BinaryIO, Callable

MAGIC = b"ALLOY-DELTA 1\n"
MAX_HEADER = 32 * 1024 * 1024
MAX_UNPACKED = 1024**3          # what a client is willing to hold in memory per file
MAX_WINDOW_LOG = 30
BUILDER = 2                     # raise it when build() finds more: the server then retries pairs it gave up on
QUICK_LEVEL = 12
SETTINGS = [(level, mem) for level in (6, 9, 1, 5, 7, 8, 4, 3, 2) for mem in (8, 9)]


class DeltaError(Exception):
    """This delta can't be built or applied here. Download the whole file instead."""


def available() -> bool:
    try:
        import zstandard  # noqa: F401
    except ImportError:
        return False
    return True


# --- deflate --------------------------------------------------------------------------------------

def _deflater(level: int, mem: int):
    return zlib.compressobj(level, zlib.DEFLATED, -15, mem)


def zlib_fingerprint(level: int, mem: int) -> str:
    """Identifies how this machine's zlib compresses at these settings, from a fixed sample."""
    noise = b"".join(hashlib.sha256(b"alloy%d" % i).digest() for i in range(1024))
    # Runs, near-repeats at several distances and incompressible stretches, to reach the matcher's different paths.
    sample = b"".join(noise[i * 97 % 30000:][:40 + i % 200] + b"alloy delta %d " % (i % 37) + bytes(i % 50)
                      for i in range(2000))
    c = _deflater(level, mem)
    return hashlib.sha256(c.compress(sample) + c.flush()).hexdigest()[:16]


def _inflate(packed, limit: int) -> tuple[bytes, int]:
    """Inflate the raw deflate stream at the start of `packed`. (contents, packed bytes used)"""
    d = zlib.decompressobj(-15)
    out = d.decompress(packed, limit + 1)
    if len(out) > limit:
        raise DeltaError("unpacks to more than the limit")
    if not d.eof:
        raise zlib.error("truncated deflate stream")
    return out, len(packed) - len(d.unused_data)


def _settings_for(contents: bytes, packed) -> tuple[int, int] | None:
    """The zlib settings that turn `contents` into exactly `packed`, or None."""
    step = 1 << 18
    for level, mem in SETTINGS:
        c = _deflater(level, mem)
        at = 0
        ok = True
        for i in range(0, len(contents) + step, step):
            block = c.compress(contents[i:i + step]) if i < len(contents) else c.flush()
            if packed[at:at + len(block)] != block:
                ok = False
                break
            at += len(block)
            if i >= len(contents):
                break
        if ok and at == len(packed):
            return level, mem
    return None


# --- finding the deflate streams of a file ----------------------------------------------------------

def _zip_streams(data: memoryview) -> list[tuple[int, int]]:
    """(offset, packed size) of every deflated entry."""
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i in z.infolist():
            if i.compress_type != zipfile.ZIP_DEFLATED or not i.compress_size:
                continue
            h = bytes(data[i.header_offset:i.header_offset + 30])
            if len(h) != 30 or h[:4] != b"PK\x03\x04":
                raise DeltaError("zip entry without a local header")
            start = i.header_offset + 30 + int.from_bytes(h[26:28], "little") + int.from_bytes(h[28:30], "little")
            out.append((start, i.compress_size))
    return sorted(out)


def _gzip_body(data: memoryview, at: int) -> int | None:
    """Where the deflate stream of the gzip member at `at` starts, or None if there is no member."""
    h = bytes(data[at:at + 10])
    if len(h) != 10 or h[:3] != b"\x1f\x8b\x08":
        return None
    flags, pos = h[3], at + 10
    if flags & 4:
        pos += 2 + int.from_bytes(data[pos:pos + 2], "little")
    for bit in (8, 16):  # file name, comment: zero-terminated
        if flags & bit:
            end = bytes(data[pos:pos + 65536]).find(b"\0")
            if end < 0:
                return None
            pos += end + 1
    return pos + (2 if flags & 2 else 0)


def unpack(data: bytes, limit: int = MAX_UNPACKED) -> tuple[bytes, list[list[int]]]:
    """The unpacked form of a file and its stream list. A file that is no zip or gzip comes back as it is."""
    view = memoryview(data)
    pieces: list = []
    streams: list[list[int]] = []
    done = total = 0        # bytes of `data` accounted for, bytes of unpacked form so far

    def add(start: int, packed_max: int) -> int:
        nonlocal done, total
        contents, used = _inflate(view[start:start + packed_max], limit - total)
        found = _settings_for(contents, view[start:start + used])
        if found:
            gap = start - done
            pieces.extend((view[done:start], contents))
            streams.append([gap, used, len(contents), *found])
            done = start + used
            total += gap + len(contents)
            if total > limit:
                raise DeltaError("unpacks to more than the limit")
        return start + used

    try:
        if data[:2] == b"\x1f\x8b":
            at = 0
            while (body := _gzip_body(view, at)) is not None:
                at = add(body, len(data)) + 8
        elif data[:2] == b"PK" or b"PK\x05\x06" in data[-65557:]:
            for start, size in _zip_streams(view):
                if start >= done:
                    add(start, size)
    except (zlib.error, zipfile.BadZipFile, NotImplementedError, ValueError, IndexError):
        pass  # not (entirely) what it looked like: the rest stays packed
    if total + len(data) - done > limit:
        raise DeltaError("unpacks to more than the limit")
    pieces.append(view[done:])
    return b"".join(pieces), streams


def _unpack_to(view: memoryview, streams: list[list[int]], unpacked: int, write: Callable) -> None:
    """Unpack exactly the listed streams (applying a delta: no searching, no guessing), a little at a time."""
    step = 1 << 16
    pos = total = 0
    for gap, packed, size, _, _ in streams:
        write(view[pos:pos + gap])
        pos += gap
        d = zlib.decompressobj(-15)
        got = 0
        for i in range(pos, pos + packed, step):
            if d.eof:
                raise DeltaError("old file does not unpack as the delta expects")
            rest = view[i:min(i + step, pos + packed)]
            while len(rest) and not d.eof:
                block = d.decompress(rest, 1 << 20)
                rest = d.unconsumed_tail
                got += len(block)
                if got > size:
                    raise DeltaError("old file does not unpack as the delta expects")
                write(block)
        while not d.eof and (block := d.decompress(b"", 1 << 20)):  # output it still held back
            got += len(block)
            write(block)
        if not d.eof or d.unused_data or got != size:
            raise DeltaError("old file does not unpack as the delta expects")
        pos += packed
        total += gap + size
    write(view[pos:])
    if total + len(view) - pos != unpacked:
        raise DeltaError("old file does not unpack as the delta expects")


def _unpack_as(data: bytes, streams: list[list[int]], unpacked: int) -> bytes:
    pieces: list = []
    _unpack_to(memoryview(data), streams, unpacked, pieces.append)
    return b"".join(pieces)


def _repack(unpacked: bytes, streams: list[list[int]], write: Callable) -> None:
    view = memoryview(unpacked)
    pos = 0
    for gap, _, size, level, mem in streams:
        write(view[pos:pos + gap])
        pos += gap
        c = _deflater(level, mem)
        for i in range(pos, pos + size, 1 << 20):
            write(c.compress(view[i:min(i + (1 << 20), pos + size)]))
        write(c.flush())
        pos += size
    write(view[pos:])


# --- building ---------------------------------------------------------------------------------------

def build(base: bytes, target: bytes, limit: int = MAX_UNPACKED, level: int = 19) -> bytes:
    """A delta that turns `base` into `target`. It may turn out no smaller than `target`; the caller decides.
    Raises DeltaError if the files have nothing to offer (say, two disk images with their own compression)."""
    import zstandard

    old, old_streams = unpack(base, limit)
    new, new_streams = unpack(target, limit)
    header = zlib.compress(json.dumps({
        "base": {"sha256": hashlib.sha256(base).hexdigest(), "size": len(base), "unpacked": len(old),
                 "streams": old_streams},
        "target": {"sha256": hashlib.sha256(target).hexdigest(), "size": len(target), "unpacked": len(new),
                   "streams": new_streams},
        "zlib": {f"{lv},{mem}": zlib_fingerprint(lv, mem) for lv, mem in sorted({(s[3], s[4]) for s in new_streams})},
    }, separators=(",", ":")).encode(), 9)
    # The window has to reach from the end of the new data back to the start of the old.
    window = min(MAX_WINDOW_LOG, max(20, (len(old) + len(new)).bit_length()))
    prefix = zstandard.ZstdCompressionDict(old, dict_type=zstandard.DICT_TYPE_RAWCONTENT) if old else None
    del old

    def compress(at_level: int) -> bytes:
        params = zstandard.ZstdCompressionParameters.from_level(at_level, window_log=window, enable_ldm=True,
                                                                write_content_size=True, write_checksum=False)
        return zstandard.ZstdCompressor(dict_data=prefix, compression_params=params).compress(new)

    # High levels take a minute where this one takes seconds, so look first whether there is anything to gain. Lower
    # ones are no use for that: in a rebuilt program the matches are short and scattered, and they miss nearly all.
    if level > QUICK_LEVEL and len(compress(QUICK_LEVEL)) > 0.95 * len(target):
        raise DeltaError("the two files have too little in common")
    body = compress(level)
    return MAGIC + len(header).to_bytes(4, "big") + header + body


# --- applying ---------------------------------------------------------------------------------------

def _side(raw, limit: int) -> dict:
    ints = [raw["size"], raw["unpacked"]]
    streams = raw["streams"]
    for s in streams:
        gap, packed, size, level, mem = s
        ints += s
        if not 1 <= level <= 9 or not 1 <= mem <= 9:
            raise DeltaError("bad delta header")
    if any(type(n) is not int or n < 0 for n in ints):
        raise DeltaError("bad delta header")
    packed_total = sum(s[0] + s[1] for s in streams)
    unpacked_total = sum(s[0] + s[2] for s in streams)
    if packed_total > raw["size"] or unpacked_total + raw["size"] - packed_total != raw["unpacked"]:
        raise DeltaError("bad delta header")
    if raw["unpacked"] > limit:
        raise DeltaError("needs more memory than allowed")
    return raw


def read_header(f: BinaryIO, limit: int = MAX_UNPACKED) -> dict:
    """Read and check the header; leaves `f` at the start of the zstd frame."""
    try:
        if f.read(len(MAGIC)) != MAGIC:
            raise DeltaError("not a delta this version can read")
        n = int.from_bytes(f.read(4), "big")
        if n > MAX_HEADER:
            raise DeltaError("bad delta header")
        d = zlib.decompressobj()
        h = json.loads(d.decompress(f.read(n), MAX_HEADER))
        return {"base": _side(h["base"], limit), "target": _side(h["target"], limit), "zlib": dict(h["zlib"])}
    except (zlib.error, ValueError, KeyError, TypeError, RecursionError) as e:
        raise DeltaError(f"bad delta header: {e}") from None


def check(header: dict) -> None:
    """Raise DeltaError if this machine's zlib would not reproduce the target."""
    needed = {f"{s[3]},{s[4]}" for s in header["target"]["streams"]}
    for key in needed:
        level, mem = map(int, key.split(","))
        if header["zlib"].get(key) != zlib_fingerprint(level, mem):
            raise DeltaError("this machine's zlib compresses differently from the server's")


def apply(delta: BinaryIO, base: bytes, out: BinaryIO, limit: int = MAX_UNPACKED) -> tuple[str, int]:
    """Write the new file to `out`. Returns its (sha256, size): compare them with the signed manifest."""
    try:
        import zstandard
    except ImportError:
        raise DeltaError("the zstandard package is not installed") from None

    h = read_header(delta, limit)
    check(h)
    if len(base) != h["base"]["size"] or hashlib.sha256(base).hexdigest() != h["base"]["sha256"]:
        raise DeltaError("delta is for a different old file")
    want = h["target"]["unpacked"]
    body = delta.read()
    try:
        if zstandard.get_frame_parameters(body).content_size != want:  # what decompress() will allocate
            raise DeltaError("bad delta body")
        old = _unpack_as(base, h["base"]["streams"], h["base"]["unpacked"])
        prefix = zstandard.ZstdCompressionDict(old, dict_type=zstandard.DICT_TYPE_RAWCONTENT) if old else None
        del old
        new = zstandard.ZstdDecompressor(dict_data=prefix, max_window_size=1 << MAX_WINDOW_LOG).decompress(body)
    except (zstandard.ZstdError, zlib.error) as e:
        raise DeltaError(f"bad delta: {e}") from None
    if len(new) != want:
        raise DeltaError("bad delta body")
    sha = hashlib.sha256()
    size = 0

    def write(b) -> None:
        nonlocal size
        sha.update(b)
        size += len(b)
        out.write(b)

    _repack(new, h["target"]["streams"], write)
    return sha.hexdigest(), size


def apply_files(delta_path, base_path, out: BinaryIO, tmp_dir=None, limit: int = MAX_UNPACKED) -> tuple[str, int]:
    """Like apply(), for a server with little memory: needs the unpacked size of both files and not much more.
    The unpacked old file goes through a temporary file in `tmp_dir`."""
    try:
        import zstandard
    except ImportError:
        raise DeltaError("the zstandard package is not installed") from None

    with open(delta_path, "rb") as f:
        h = read_header(f, limit)
        body = f.read()
    check(h)
    want = h["target"]["unpacked"]
    prefix = None
    try:
        if zstandard.get_frame_parameters(body).content_size != want:
            raise DeltaError("bad delta body")
        with open(base_path, "rb") as f, tempfile.TemporaryFile(dir=tmp_dir) as t:
            sha = hashlib.sha256()
            for block in iter(lambda: f.read(1 << 20), b""):
                sha.update(block)
            if f.tell() != h["base"]["size"] or sha.hexdigest() != h["base"]["sha256"]:
                raise DeltaError("delta is for a different old file")
            if h["base"]["size"]:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m, memoryview(m) as view:
                    _unpack_to(view, h["base"]["streams"], h["base"]["unpacked"], t.write)
            t.flush()
            if t.tell():
                with mmap.mmap(t.fileno(), 0, access=mmap.ACCESS_READ) as m:
                    prefix = zstandard.ZstdCompressionDict(m, dict_type=zstandard.DICT_TYPE_RAWCONTENT)
        new = zstandard.ZstdDecompressor(dict_data=prefix, max_window_size=1 << MAX_WINDOW_LOG).decompress(body)
    except (zstandard.ZstdError, zlib.error) as e:
        raise DeltaError(f"bad delta: {e}") from None
    if len(new) != want:
        raise DeltaError("bad delta body")
    sha = hashlib.sha256()
    size = 0

    def write(b) -> None:
        nonlocal size
        sha.update(b)
        size += len(b)
        out.write(b)

    _repack(new, h["target"]["streams"], write)
    return sha.hexdigest(), size
