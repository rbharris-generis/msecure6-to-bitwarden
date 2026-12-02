"""Parse an mSecure 6 CSV export into plain Python records.

This module is the only place that understands the mSecure file layout. It
does no conversion and no file output: it takes the text of an export and
returns ``ParsedRecord`` objects plus a list of value-free warnings.

Format facts this parser relies on, and where each one comes from
-----------------------------------------------------------------
mSecure publishes no full specification. Each fact below is marked
CONFIRMED (seen in the sanitized sample in ``tests/data/``) or ASSUMED
(not seen; the parser is written so a wrong assumption causes a warning
rather than silent data loss).

* CONFIRMED: UTF-8 text, no byte order mark (a BOM is still accepted).
  Line endings: the full export (counts only) ends records with LF and
  writes line breaks typed inside a note as a bare CR. The small sample
  file had CRLF, probably from being re-saved in an editor. All three
  (CRLF, LF, CR) are therefore treated as physical line breaks, and record
  assembly decides which ones end a record.
* CONFIRMED: the first line is a banner, ``mSecure6 CSV export file``,
  followed by trailing commas (padding, see below). A forum report says
  the Windows app omits the banner, so it is skipped only when it matches.
* CONFIRMED: every row is padded with empty trailing columns so that all
  rows have the same column count as the widest row. Empty columns after
  the note column are therefore ignored.
* CONFIRMED: standard CSV quoting. A column is wrapped in double quotes
  when it contains a comma. That applies to the note column and to a whole
  ``Label|Type|Value`` field entry (the quotes surround the entire entry).
* CONFIRMED: line breaks inside a note are written as the two characters
  backslash and ``n`` (``\\n``) on the SAME physical line. In the sample
  every record is exactly one physical line.
* CONFIRMED (dry run on a full export, counts only): SOME notes contain
  real, unescaped, unquoted line breaks, so a record can continue on
  following physical lines that have no ``Title|ID`` column. See
  ``assemble_records`` rule 3.
* ASSUMED: a double quote inside a value is doubled (``""``), as in
  RFC 4180. The sample has no double quote in any value. Python's ``csv``
  module uses that rule.
* ASSUMED: a literal backslash in user data is not itself escaped, so a
  value that really contains backslash-n is indistinguishable from a line
  break. We decode every ``\\n`` as a newline. This is a known limitation.
* CONFIRMED: a value may contain pipes (e.g. a password ``a|6|b``), so a
  field entry is split on at most the first two pipes.
* CONFIRMED: column 0 is ``Title|NumericID``; the ID is not always long
  (a 3-digit ID was seen). Hand-built files may omit the ID.

Unconfirmed quirk handled defensively
-------------------------------------
A third-party README reports that some exports write a line break as a
REAL line break followed by ``\\n`` at the start of the next physical line.
The sample does not do this, but supporting it costs little: a physical
line that starts with a literal ``\\n`` is glued onto the previous record.
Likewise a physical line that ends while a quoted column is still open is
glued to the next one (standard CSV multi-line quoting). Both cases are
counted as notices (see ``ParseResult``) so the user knows they occurred.

Security note
-------------
Nothing in this module may put a title, label, value, note, tag or URL
into a warning, log or exception message. Warnings carry only a record
number, a physical line number, a field type number and a fixed message.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Matches the banner line. mSecure pads it with commas to the file's
#: column count, so any number of trailing commas (and stray whitespace)
#: is allowed. The version digit is optional so a future "mSecure7 CSV
#: export file" banner is also recognised.
BANNER_PATTERN = re.compile(r"^\s*msecure\s*\d*\s+csv\s+export\s+file\s*,*\s*$", re.IGNORECASE)

#: Splits text into physical lines. We avoid ``str.splitlines()`` on
#: purpose: it also splits on form feed, vertical tab, U+2028 and other
#: characters that could legitimately appear inside a note.
PHYSICAL_LINE_SPLIT = re.compile(r"\r\n|\r|\n")

#: The two-character escape mSecure uses for a line break inside a value.
ESCAPED_NEWLINE = "\\n"

#: A physical line that begins a record: a title column ending in
#: ``|digits``, followed by a comma. The title is either quoted (and may
#: then contain commas and doubled quotes) or unquoted (no comma, no quote).
#: Used only when the file carries record IDs (see ``parse_text``).
RECORD_START_PATTERN = re.compile(r'^(?:"(?:[^"]|"")*\|\d+"|[^",]*\|\d+),')

#: Index of each fixed column in a record row.
COL_TITLE, COL_TEMPLATE, COL_TAGS, COL_NOTE = 0, 1, 2, 3
FIRST_FIELD_COLUMN = 4


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParseWarning:
    """A diagnostic that is safe to print.

    By construction it holds no data from the export: ``message`` must be a
    fixed string written in this source code, never formatted with values.
    """

    record_number: Optional[int]  # 1-based position among data records
    line_number: Optional[int]  # 1-based physical line in the file
    message: str
    type_id: Optional[int] = None  # mSecure field type, when relevant

    def __str__(self) -> str:
        parts = []
        if self.record_number is not None:
            parts.append(f"record {self.record_number}")
        if self.line_number is not None:
            parts.append(f"line {self.line_number}")
        if self.type_id is not None:
            parts.append(f"field type {self.type_id}")
        where = ", ".join(parts) if parts else "file"
        return f"{where}: {self.message}"


@dataclass
class FieldEntry:
    """One ``Label|Type|Value`` column.

    ``type_id`` is None when the type part was missing or not a number;
    the converter then treats the entry as plain text.
    """

    label: str
    type_id: Optional[int]
    value: str


@dataclass
class ParsedRecord:
    """One mSecure item, split into its parts but not yet interpreted."""

    record_number: int  # 1-based, in file order, banner excluded
    line_number: int  # physical line where the record starts
    title: str
    record_id: Optional[str]  # mSecure's numeric ID, if present (not exported)
    template: str
    tags: List[str]
    note: str
    fields: List[FieldEntry] = field(default_factory=list)
    #: Non-empty columns after the note that are not field entries. Kept so
    #: the converter can preserve them instead of dropping them.
    unparsed_columns: List[str] = field(default_factory=list)


@dataclass
class ParseResult:
    """Everything the parser produced for one file."""

    records: List[ParsedRecord]
    #: Problems that may mean data was misread or not mapped. Any warning
    #: makes the CLI exit with status 1.
    warnings: List[ParseWarning]
    #: Informational structure facts (e.g. a record spanning lines, a
    #: missing record ID). Legitimate in valid files, so they do not change
    #: the exit status, but they are counted in the summary.
    notices: List[ParseWarning]
    banner_present: bool
    #: Counts of each line-ending style in the raw text ("CRLF", "LF", "CR").
    #: Value-free, and useful for diagnosing records that span lines.
    line_endings: Dict[str, int] = field(default_factory=dict)


@dataclass
class _LogicalRecord:
    """Internal: the raw text of one record after line assembly."""

    line_number: int
    text: str


# ---------------------------------------------------------------------------
# Stage 1: physical lines and banner
# ---------------------------------------------------------------------------


def split_physical_lines(text: str) -> List[str]:
    """Split file text into physical lines, dropping one trailing empty line.

    A leading BOM is removed here as well as by the ``utf-8-sig`` codec, so
    callers that pass in already-decoded text still get the right result.
    """
    if text.startswith("﻿"):
        text = text[1:]
    lines = PHYSICAL_LINE_SPLIT.split(text)
    # A file that ends with a newline yields one empty string at the end.
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def count_line_endings(text: str) -> Dict[str, int]:
    """Count CRLF, bare LF and bare CR line endings (value-free diagnostics).

    A mix (e.g. mostly CRLF plus some bare LF) usually means line breaks
    typed inside notes were written to the export without escaping.
    """
    crlf = text.count("\r\n")
    return {"CRLF": crlf, "LF": text.count("\n") - crlf, "CR": text.count("\r") - crlf}


def is_banner(line: str) -> bool:
    """True if ``line`` is the mSecure export banner."""
    return bool(BANNER_PATTERN.match(line))


# ---------------------------------------------------------------------------
# Stage 2: record assembly (physical lines -> logical records)
# ---------------------------------------------------------------------------


def has_open_quote(text: str) -> bool:
    """True if ``text`` ends inside a quoted CSV column.

    With RFC 4180 quoting, an escaped quote is written as two quotes, so it
    never changes parity. An odd number of quote characters therefore means
    a quoted column is still open. This is deliberately simple; ``csv``
    does the real parsing later and reports anything this check misses.
    """
    return text.count('"') % 2 == 1


def assemble_records(
    lines: List[str],
    first_line_number: int,
    warnings: List[ParseWarning],
    notices: List[ParseWarning],
    id_mode: bool = False,
) -> List[_LogicalRecord]:
    """Group physical lines into logical records.

    A physical line continues the current record when any of these holds:

    1. The current record has an unclosed double quote (standard CSV
       multi-line quoting). The line break is kept as a real newline, which
       the ``csv`` module accepts inside a quoted column.
    2. The line starts with a literal ``\\n`` (the third-party quirk in the
       module docstring). The physical break is dropped and the literal
       ``\\n`` is kept, so escape decoding turns it into a newline.
    3. ``id_mode`` is on and the line does NOT start with ``Title|digits,``.
       CONFIRMED by a dry run on a full export: some notes contain real,
       unescaped, unquoted line breaks, so a single record continues on
       lines that have no title column of their own. The break is replaced
       by a literal ``\\n`` so the record stays one CSV line (an unquoted
       real newline would end the CSV row) and decodes to a newline later.

    Otherwise the line starts a new record.

    Blank lines: outside a record they are separators. In ``id_mode`` a
    blank line may also be an empty line inside a multi-line note, so blank
    lines are held back and added to the record only if a continuation
    line follows them. Blank lines before the next record start, or at the
    end of the file, are dropped.

    ``first_line_number`` is the 1-based file line of ``lines[0]`` so
    notices and warnings point at the right place.
    """
    records: List[_LogicalRecord] = []
    current: Optional[_LogicalRecord] = None
    pending_blank_lines = 0  # blank lines seen since the last non-blank line

    for offset, line in enumerate(lines):
        line_number = first_line_number + offset

        if current is not None and has_open_quote(current.text):
            current.text += "\n" * (pending_blank_lines + 1) + line
            pending_blank_lines = 0
            notices.append(ParseWarning(len(records), line_number, "record continues on this line (quoted line break)"))
            continue

        if line.strip() == "":
            pending_blank_lines += 1
            continue

        if current is not None and line.startswith(ESCAPED_NEWLINE):
            current.text += ESCAPED_NEWLINE * pending_blank_lines + line
            pending_blank_lines = 0
            notices.append(ParseWarning(len(records), line_number, "record continues on this line (leading \\n marker)"))
            continue

        if current is not None and id_mode and not RECORD_START_PATTERN.match(line):
            current.text += ESCAPED_NEWLINE * (pending_blank_lines + 1) + line
            pending_blank_lines = 0
            notices.append(ParseWarning(len(records), line_number, "record continues on this line (unquoted line break)"))
            continue

        pending_blank_lines = 0
        current = _LogicalRecord(line_number=line_number, text=line)
        records.append(current)

    if current is not None and has_open_quote(current.text):
        warnings.append(ParseWarning(len(records), current.line_number, "quoted column is never closed"))

    return records


# ---------------------------------------------------------------------------
# Stage 3: columns and field entries
# ---------------------------------------------------------------------------


def split_columns(text: str) -> Optional[List[str]]:
    """Split one logical record into CSV columns.

    Returns None if the ``csv`` module rejects the text. We never let a
    ``csv.Error`` escape, because its message could in principle quote
    part of the line.
    """
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error:
        return None
    if len(rows) != 1:
        # More than one row means an embedded newline was outside quotes,
        # which assembly should have prevented; treat as malformed.
        return None
    return rows[0]


def decode_escapes(value: str) -> str:
    """Turn mSecure's literal ``\\n`` escapes into real newlines."""
    return value.replace(ESCAPED_NEWLINE, "\n")


def split_title(column: str) -> Tuple[str, Optional[str]]:
    """Split ``Title|123`` into (title, id).

    We split on the LAST pipe, and only if what follows is all digits, so a
    title that itself contains a pipe survives intact. Surrounding
    whitespace is trimmed from the title (the sample has a trailing space
    before the pipe, which is not meaningful).
    """
    head, sep, tail = column.rpartition("|")
    if sep and tail.strip().isdigit():
        return head.strip(), tail.strip()
    return column.strip(), None


def split_tags(column: str) -> List[str]:
    """Split the tags column (``"a,b,c"``) into a clean list."""
    return [tag.strip() for tag in column.split(",") if tag.strip()]


def parse_field_entry(column: str) -> Optional[FieldEntry]:
    """Parse one ``Label|Type|Value`` column.

    ``split("|", 2)`` (two splits at most) keeps any further pipes inside
    the value. Returns None when the column has no pipe at all, because
    then we cannot tell label from value; the caller keeps such a column
    as "unparsed" text instead of guessing.

    If the type part is present but not a number, ``type_id`` is None and
    the entry is treated as text by the converter.
    """
    parts = column.split("|", 2)
    if len(parts) < 2:
        return None
    label = parts[0]
    type_text = parts[1].strip()
    value = parts[2] if len(parts) == 3 else ""
    # isdigit() guard: int() on arbitrary text raises a ValueError whose
    # message contains the text, which must never reach the console.
    type_id = int(type_text) if type_text.isdigit() else None
    return FieldEntry(label=decode_escapes(label).strip(), type_id=type_id, value=decode_escapes(value))


def build_record(
    logical: _LogicalRecord, record_number: int, warnings: List[ParseWarning], notices: List[ParseWarning]
) -> Optional[ParsedRecord]:
    """Turn one logical record into a ``ParsedRecord``, or None if unusable."""
    columns = split_columns(logical.text)
    if columns is None:
        warnings.append(ParseWarning(record_number, logical.line_number, "malformed CSV quoting; record skipped"))
        return None
    if len(columns) < 2 or not columns[COL_TEMPLATE].strip():
        warnings.append(ParseWarning(record_number, logical.line_number, "record has no template column; record skipped"))
        return None

    # Pad short rows so the fixed columns always exist.
    columns = columns + [""] * max(0, FIRST_FIELD_COLUMN - len(columns))

    title, record_id = split_title(decode_escapes(columns[COL_TITLE]))
    if record_id is None:
        notices.append(ParseWarning(record_number, logical.line_number, "title column has no numeric record ID"))

    if "|" in columns[COL_TEMPLATE]:
        # A pipe never appears in a template name, so this column is almost
        # certainly a field entry: record assembly went wrong for this row.
        warnings.append(
            ParseWarning(record_number, logical.line_number, "template column looks like a field entry; line assembly may be wrong")
        )

    record = ParsedRecord(
        record_number=record_number,
        line_number=logical.line_number,
        title=title,
        record_id=record_id,
        template=columns[COL_TEMPLATE].strip(),
        tags=split_tags(columns[COL_TAGS]),
        note=decode_escapes(columns[COL_NOTE]),
    )

    for column in columns[FIRST_FIELD_COLUMN:]:
        if column.strip() == "":
            continue  # padding column (see module docstring)
        entry = parse_field_entry(column)
        if entry is None:
            record.unparsed_columns.append(decode_escapes(column))
            warnings.append(
                ParseWarning(record_number, logical.line_number, "column is not a Label|Type|Value entry; kept as text")
            )
            continue
        if entry.type_id is None:
            warnings.append(
                ParseWarning(record_number, logical.line_number, "field type is not a number; kept as text")
            )
        record.fields.append(entry)

    return record


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def parse_text(text: str) -> ParseResult:
    """Parse the full decoded text of an mSecure export."""
    warnings: List[ParseWarning] = []
    notices: List[ParseWarning] = []
    lines = split_physical_lines(text)

    banner_present = bool(lines) and is_banner(lines[0])
    data_lines = lines[1:] if banner_present else lines
    first_line_number = 2 if banner_present else 1
    if not banner_present and lines:
        notices.append(ParseWarning(None, 1, "no mSecure banner line; treating line 1 as data"))

    # ID mode: if the first record line carries a numeric record ID, assume
    # every record does (true of every mSecure export seen so far). Then a
    # line without ``Title|digits,`` can be recognised as a continuation.
    # Hand-built files without IDs fall back to one record per line.
    first_data = next((line for line in data_lines if line.strip()), "")
    id_mode = bool(RECORD_START_PATTERN.match(first_data))

    records: List[ParsedRecord] = []
    for index, logical in enumerate(assemble_records(data_lines, first_line_number, warnings, notices, id_mode), start=1):
        record = build_record(logical, index, warnings, notices)
        if record is not None:
            records.append(record)

    return ParseResult(
        records=records,
        warnings=warnings,
        notices=notices,
        banner_present=banner_present,
        line_endings=count_line_endings(text),
    )


def parse_stream(stream: io.TextIOBase) -> ParseResult:
    """Parse from an already-open text stream (opened read-only by the caller)."""
    return parse_text(stream.read())
