"""Compressed committed fixtures used by search and archive backfill cases."""

from __future__ import annotations

import gzip
import io
import tarfile


def token_stream_archive() -> bytes:
    """A lexer's token dump, gzip-compressed: a few hundred kilobytes, as such
    archives are, larger than the tracked-file check reads, and with a NUL in
    its fourth byte. Shared with the benign gate's fixture repository."""
    tokens = ", ".join(f'"tok{index}"' for index in range(40000))
    stream = f'{{"tokens": [{tokens}]}}\n'.encode()
    return gzip.compress(stream, compresslevel=0, mtime=0)


def release_archive() -> bytes:
    """A packed release as macOS `tar` writes it: two members with pax attribute headers, gzipped."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in (("package/README.md", b"# App\n"), ("package/index.js", b"export default 1;\n")):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.pax_headers = {"SCHILY.xattr.com.apple.provenance": "\x01\x02"}
            archive.addfile(member, io.BytesIO(data))
    return gzip.compress(packed.getvalue(), mtime=0)
