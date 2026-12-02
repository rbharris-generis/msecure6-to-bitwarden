"""Command line entry point: argument handling, file safety, run summary.

Usage::

    msecure6_to_bitwarden INPUT [-o OUTPUT] [--folder-by-type] [--force] [--dry-run]

Exit codes
----------
0  every record converted with no warnings
1  output written (or, with --dry-run, would be written) but some records
   produced warnings; read the summary before importing
2  invalid arguments, unreadable input, or an unsafe output path; nothing
   was written

Security rules enforced here
----------------------------
* The input is opened read-only ("r" mode) and never touched again.
* The output is created with permission bits 0600 (owner read/write only)
  at creation time, so there is no window in which it is world-readable.
* We refuse to write when the output resolves to the same file as the
  input, and refuse to replace an existing output unless --force is given.
* Nothing printed contains data from the export: only counts, record
  numbers, line numbers and field type numbers. Exceptions from deeper
  code are caught at the top level and reported by TYPE NAME only,
  because some built-in exception messages quote the offending text
  (``int("x")`` -> "invalid literal for int() with base 10: 'x'").
* No network access: the standard library modules used here never open
  sockets.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import List, Optional, TextIO

from . import __version__
from .convert import BUILTIN_TEMPLATES, ConversionResult, convert_records
from .parser import ParseResult, ParseWarning, parse_stream

EXIT_OK, EXIT_WARNINGS, EXIT_FAILURE = 0, 1, 2

#: Output file permission bits: owner read/write only.
OUTPUT_MODE = 0o600

DEFAULT_SUFFIX = ".bitwarden.json"

#: Cap on individual warning lines printed, so a badly broken file does
#: not scroll the summary away. The total is always printed.
MAX_WARNINGS_SHOWN = 50

DELETE_REMINDER = (
    "REMINDER: the CSV export and the JSON file both contain every password in\n"
    "plain text. Once you have verified the import in Bitwarden, securely delete\n"
    "both files, empty the Trash, and check that no backup (e.g. Time Machine or a\n"
    "cloud-synced folder) kept a copy."
)


class UsageError(Exception):
    """A problem with arguments or paths. Message must contain no data values."""


# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msecure6_to_bitwarden",
        description="Convert an mSecure 6 CSV export to an unencrypted Bitwarden JSON import file. Works offline.",
    )
    parser.add_argument("input", type=Path, help="mSecure 6 CSV export file")
    parser.add_argument("-o", "--output", type=Path, help=f"output path (default: INPUT with extension replaced by {DEFAULT_SUFFIX})")
    parser.add_argument("--folder-by-type", action="store_true", help="create one Bitwarden folder per mSecure template")
    parser.add_argument("--force", action="store_true", help="replace OUTPUT if it already exists")
    parser.add_argument("--dry-run", action="store_true", help="parse and convert, print the summary, write nothing")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def default_output_path(input_path: Path) -> Path:
    """``export.csv`` -> ``export.bitwarden.json`` (same directory)."""
    return input_path.with_suffix(DEFAULT_SUFFIX)


# ---------------------------------------------------------------------------
# File safety
# ---------------------------------------------------------------------------


def same_file(a: Path, b: Path) -> bool:
    """True if two paths name the same file, following symlinks.

    ``samefile`` compares device and inode, which also catches hard links
    and case-insensitive filesystems (the default on macOS). It needs both
    files to exist, so ``resolve()`` is the fallback.
    """
    try:
        return a.samefile(b)
    except OSError:
        return a.resolve() == b.resolve()


def check_paths(input_path: Path, output_path: Path, force: bool, dry_run: bool) -> None:
    """Raise UsageError if the run would be unsafe. Writes nothing."""
    if not input_path.is_file():
        raise UsageError("input file does not exist or is not a regular file")
    if same_file(input_path, output_path):
        raise UsageError("output path is the same file as the input; refusing to run")
    if dry_run:
        return
    if output_path.exists() or output_path.is_symlink():
        if output_path.is_dir():
            raise UsageError("output path is a directory")
        if not force:
            raise UsageError("output file already exists; pass --force to replace it")
    if not output_path.parent.is_dir():
        raise UsageError("output directory does not exist")


def read_input(input_path: Path) -> ParseResult:
    """Open the export read-only and parse it.

    ``utf-8-sig`` strips a byte order mark if one is present.
    ``newline=""`` stops Python translating line endings, so the parser
    sees the real CRLF/LF/CR characters and handles them itself.
    """
    with open(input_path, "r", encoding="utf-8-sig", newline="") as stream:
        return parse_stream(stream)


def write_output(document: dict, output_path: Path, force: bool) -> None:
    """Write the JSON with mode 0600.

    Without --force: ``O_CREAT | O_EXCL`` creates the file atomically and
    fails if something appeared at that path since ``check_paths`` ran.

    With --force: write to a new 0600 temp file in the same directory, then
    ``os.replace`` it over the target. The replace is atomic, so a crash
    never leaves a half-written file, and the result keeps 0600 even if the
    old file had looser permissions.
    """
    if not force:
        fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, OUTPUT_MODE)
        _write_json_fd(fd, document)
        return

    # mkstemp creates the file with 0600 and O_EXCL.
    fd, temp_name = tempfile.mkstemp(prefix=".msecure-convert-", suffix=".tmp", dir=str(output_path.parent))
    try:
        _write_json_fd(fd, document)
        os.replace(temp_name, output_path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _write_json_fd(fd: int, document: dict) -> None:
    """Write JSON to an open descriptor, flush it to disk, and close it."""
    try:
        os.fchmod(fd, OUTPUT_MODE)  # belt and braces; no-op where unsupported
    except (AttributeError, OSError):
        pass
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
        # ensure_ascii=False keeps non-ASCII text readable; json escapes
        # newlines in notes as \n, which Bitwarden reads back as newlines.
        json.dump(document, out, ensure_ascii=False, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def _print_counter(title: str, counter, out: TextIO) -> None:
    print(f"  {title}:", file=out)
    if not counter:
        print("    (none)", file=out)
    # Numbers (type IDs) sort numerically and come first; text keys sort
    # alphabetically. The tuple keeps int and str from being compared.
    def sort_key(kv):
        key = kv[0]
        return (0, key, "") if isinstance(key, int) else (1, 0, str(key))

    for key, count in sorted(counter.items(), key=sort_key):
        print(f"    {key}: {count}", file=out)


def safe_template_counts(counter: Counter) -> Counter:
    """Template counts with every non-built-in name replaced by a placeholder.

    Why: the template column is data from the export. A misparsed row once
    put a field value (a URL with session tokens) into that column, and the
    summary printed it. Built-in names such as "Login" are safe to show;
    anything else becomes "other template #N (L chars)" so the user can
    still tell how many distinct custom names there are without seeing them.
    The real names still reach the JSON (the ``mSecure type`` field and,
    with --folder-by-type, folder names).
    """
    safe: Counter = Counter()
    others = sorted(name for name in counter if name.strip().lower() not in BUILTIN_TEMPLATES)
    for name, count in counter.items():
        if name.strip().lower() in BUILTIN_TEMPLATES:
            safe[name] += count
        else:
            safe[f"other template #{others.index(name) + 1} ({len(name)} chars)"] += count
    return safe


def print_summary(parsed: ParseResult, converted: ConversionResult, warnings: List[ParseWarning], out: TextIO) -> None:
    """Print counts only; see ``safe_template_counts`` for template names."""
    stats = converted.stats
    endings = parsed.line_endings
    print("Summary", file=out)
    print(f"  banner line present: {'yes' if parsed.banner_present else 'no'}", file=out)
    print(f"  line endings: CRLF {endings.get('CRLF', 0)}, LF {endings.get('LF', 0)}, CR {endings.get('CR', 0)}", file=out)
    print(f"  records parsed: {len(parsed.records)}", file=out)
    print(f"  items produced: {len(converted.document['items'])}", file=out)
    print(f"  folders created: {len(converted.document['folders'])}", file=out)
    _print_counter("items by Bitwarden type", stats.items_by_bw_type, out)
    _print_counter("items by mSecure template", safe_template_counts(stats.items_by_template), out)
    _print_counter("fields by mSecure type ID", stats.fields_by_type_id, out)
    print(f"  empty field entries dropped: {stats.empty_fields_dropped}", file=out)
    print(f"  items that needed a fallback: {stats.items_with_fallback}", file=out)
    if stats.fallback_kinds:
        _print_counter("fallbacks by kind", stats.fallback_kinds, out)
    print(f"  notices (informational): {len(parsed.notices)}", file=out)
    # Listed so the user can spot-check those items after import. Record N
    # is items[N-1] in the JSON. Locations only, never values.
    for notice in parsed.notices[:MAX_WARNINGS_SHOWN]:
        print(f"    - {notice}", file=out)
    if len(parsed.notices) > MAX_WARNINGS_SHOWN:
        print(f"    ... {len(parsed.notices) - MAX_WARNINGS_SHOWN} more", file=out)
    print(f"  warnings: {len(warnings)}", file=out)
    for warning in warnings[:MAX_WARNINGS_SHOWN]:
        print(f"    - {warning}", file=out)
    if len(warnings) > MAX_WARNINGS_SHOWN:
        print(f"    ... {len(warnings) - MAX_WARNINGS_SHOWN} more", file=out)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(argv: Optional[List[str]] = None, out: TextIO = sys.stdout, err: TextIO = sys.stderr) -> int:
    """Run the tool and return its exit code (separate from ``main`` for tests)."""
    args = build_arg_parser().parse_args(argv)  # exits with 2 on bad arguments
    output_path: Path = args.output or default_output_path(args.input)

    try:
        check_paths(args.input, output_path, args.force, args.dry_run)
        parsed = read_input(args.input)
    except UsageError as exc:
        print(f"error: {exc}", file=err)
        return EXIT_FAILURE
    except UnicodeDecodeError:
        print("error: input is not valid UTF-8 text", file=err)
        return EXIT_FAILURE
    except OSError as exc:
        # strerror is the OS's text ("Permission denied"); it never quotes file contents.
        print(f"error: cannot read input ({exc.strerror or type(exc).__name__})", file=err)
        return EXIT_FAILURE

    converted = convert_records(parsed.records, folder_by_type=args.folder_by_type)
    warnings = parsed.warnings + converted.warnings
    print_summary(parsed, converted, warnings, out)

    if args.dry_run:
        print("Dry run: no file written.", file=out)
    else:
        try:
            write_output(converted.document, output_path, args.force)
        except FileExistsError:
            print("error: output file appeared during the run; nothing written", file=err)
            return EXIT_FAILURE
        except OSError as exc:
            print(f"error: cannot write output ({exc.strerror or type(exc).__name__})", file=err)
            return EXIT_FAILURE
        print(f"Wrote {len(converted.document['items'])} items to {output_path} (mode 600).", file=out)

    print("", file=out)
    print(DELETE_REMINDER, file=out)
    return EXIT_WARNINGS if warnings else EXIT_OK


def main() -> None:
    """Console entry point.

    The catch-all prints only the exception's type name: a traceback or
    ``str(exc)`` from an unexpected bug could include secret values.
    """
    try:
        code = run()
    except KeyboardInterrupt:
        print("interrupted; nothing further written", file=sys.stderr)
        code = EXIT_FAILURE
    except Exception as exc:  # noqa: BLE001 - deliberate, see docstring
        print(f"internal error ({type(exc).__name__}); details suppressed to avoid printing secrets", file=sys.stderr)
        code = EXIT_FAILURE
    sys.exit(code)


if __name__ == "__main__":
    main()
