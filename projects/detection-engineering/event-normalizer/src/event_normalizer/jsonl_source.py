"""Open one saved UTF-8 JSON Lines file, optionally gzip-compressed."""

from contextlib import contextmanager
import gzip
from io import BufferedReader, RawIOBase, TextIOWrapper
from pathlib import Path
import zlib

DEFAULT_INPUT_BYTES = 16 * 1024 * 1024
MAX_INPUT_BYTES = 1024 * 1024 * 1024


class JsonlSourceError(ValueError):
    """The compressed saved input did not decode completely."""


def input_byte_limit(value):
    size = int(value)
    if not 1 <= size <= MAX_INPUT_BYTES:
        raise ValueError('file input budget must be 1 byte to 1 GiB')
    return size


class _Budgeted(RawIOBase):
    def __init__(self, source, limit):
        self.source, self.remaining = source, limit

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.source.read(min(len(buffer), self.remaining+1))
        if len(data) > self.remaining:
            raise JsonlSourceError('file input exceeds expanded-byte budget')
        self.remaining -= len(data)
        buffer[:len(data)] = data
        return len(data)

    def close(self):
        try:
            self.source.close()
        finally:
            super().close()


@contextmanager
def open_jsonl(path, *, max_bytes=DEFAULT_INPUT_BYTES):
    """Detect gzip bytes on the same open file and stream decompressed text."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_INPUT_BYTES:
        raise ValueError('file input budget must be an integer from 1 byte to 1 GiB')
    try:
        with Path(path).open('rb') as raw:
            compressed = raw.peek(2).startswith(b'\x1f\x8b')
            binary = gzip.GzipFile(fileobj=raw, mode='rb') if compressed else raw
            with TextIOWrapper(BufferedReader(_Budgeted(binary, max_bytes)), encoding='utf-8') as source:
                yield source
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise JsonlSourceError('invalid or incomplete gzip JSON Lines input') from exc
