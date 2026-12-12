"""Command-line interface for newline-delimited security events."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Sequence, TextIO

from .jsonl_source import DEFAULT_INPUT_BYTES, input_byte_limit, open_jsonl
from .attack import map_attack_candidates
from .normalizer import NormalizationError, normalize_event

MAX_LINE_CHARS = 1024 * 1024


class JsonlInputError(ValueError):
    """Raised when a JSON Lines record cannot be decoded or normalized."""


def normalize_jsonl(
    source: TextIO,
    destination: TextIO,
    *,
    source_name: str = "<stdin>",
    include_attack_mappings: bool = False,
) -> int:
    """Normalize non-empty JSON Lines records and return the emitted count."""

    emitted = 0
    line_number = 0
    while True:
        line = source.readline(MAX_LINE_CHARS + 1)
        if not line:
            break
        line_number += 1
        if len(line) > MAX_LINE_CHARS:
            raise JsonlInputError(f"{source_name}:{line_number}: line exceeds 1 Mi characters")
        if not line.strip():
            continue

        try:
            raw_event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise JsonlInputError(
                f"{source_name}:{line_number}: invalid JSON ({exc.msg})"
            ) from exc
        except (ValueError, RecursionError) as exc:
            raise JsonlInputError(f"{source_name}:{line_number}: invalid JSON") from exc

        try:
            event = normalize_event(raw_event)
        except (NormalizationError, OverflowError, RecursionError) as exc:
            raise JsonlInputError(f"{source_name}:{line_number}: {exc}") from exc

        output = event.to_dict()
        if include_attack_mappings:
            output["attack_mappings"] = [
                candidate.to_dict() for candidate in map_attack_candidates(event)
            ]
        try:
            rendered = json.dumps(output, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (ValueError, RecursionError) as exc:
            raise JsonlInputError(f"{source_name}:{line_number}: event is not finite JSON") from exc
        destination.write(rendered)
        destination.write("\n")
        emitted += 1

    return emitted


@contextmanager
def _file_output(path: Path):
    """Replace a regular output only after complete normalization and flush."""
    if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("output must be a regular file, not a symlink or special file")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                prefix=".normalize-", dir=path.parent, delete=False) as target:
            temporary = Path(target.name)
            yield target
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-event-normalizer",
        description="Normalize Suricata EVE and Zeek JSON Lines records.",
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="plain/gzip JSONL path, or - for text standard input (default: -)",
    )
    parser.add_argument(
        "--attack-mappings",
        action="store_true",
        help="include conservative ATT&CK candidates and their evidence",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="replace a file after complete validation, or - for streaming stdout (default: -)",
    )
    parser.add_argument("--max-input-bytes", type=input_byte_limit, default=DEFAULT_INPUT_BYTES,
        help="expanded file byte budget, 1 byte to 1 GiB (default: 16 MiB); text stdin unchanged")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the JSON Lines command and return a process exit status."""

    args = _argument_parser().parse_args(argv)

    try:
        if args.input != "-" and args.output != "-":
            source_path, output_path = Path(args.input), Path(args.output)
            if (source_path.resolve() == output_path.resolve() or
                    (output_path.exists() and source_path.samefile(output_path))):
                raise ValueError("input and output paths must be different")
        with ExitStack() as stack:
            if args.input == "-":
                source = sys.stdin
                source_name = "<stdin>"
            else:
                source = stack.enter_context(
                    open_jsonl(args.input, max_bytes=args.max_input_bytes)
                )
                source_name = args.input

            if args.output == "-":
                destination = sys.stdout
            else:
                destination = stack.enter_context(_file_output(Path(args.output)))

            normalize_jsonl(
                source,
                destination,
                source_name=source_name,
                include_attack_mappings=args.attack_mappings,
            )
    except (ValueError, OSError, UnicodeError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0
