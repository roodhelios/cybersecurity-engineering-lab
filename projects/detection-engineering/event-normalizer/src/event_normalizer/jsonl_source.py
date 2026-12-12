"""Open one saved UTF-8 JSON Lines file, optionally gzip-compressed."""

from contextlib import contextmanager
import gzip
from io import TextIOWrapper
from pathlib import Path
import zlib


class JsonlSourceError(ValueError):
    """The compressed saved input did not decode completely."""


@contextmanager
def open_jsonl(path):
    """Detect gzip bytes on the same open file and stream decompressed text."""
    try:
        with Path(path).open('rb') as raw:
            compressed = raw.peek(2).startswith(b'\x1f\x8b')
            binary = gzip.GzipFile(fileobj=raw, mode='rb') if compressed else raw
            with TextIOWrapper(binary, encoding='utf-8') as source:
                yield source
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise JsonlSourceError('invalid or incomplete gzip JSON Lines input') from exc
