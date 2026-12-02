"""Tests for msecure6_to_bitwarden.parser.

All data here is synthetic. Rows are modeled on the STRUCTURE of the
sanitized sample (CRLF endings, banner padded with commas, rows padded with
empty trailing columns, literal \\n escapes, whole-entry quoting) and never
on its values.

Written as unittest.TestCase classes so they run with either
``python -m pytest`` or ``python -m unittest``.
"""

import unittest

from msecure6_to_bitwarden.parser import (
    assemble_records,
    is_banner,
    parse_field_entry,
    parse_text,
    split_title,
)

BANNER = "mSecure6 CSV export file,,,,,,,"


def make_file(*rows: str, banner: bool = True, eol: str = "\r\n", bom: bool = False) -> str:
    """Build export text the way mSecure writes it (CRLF, no final newline)."""
    lines = ([BANNER] if banner else []) + list(rows)
    return ("﻿" if bom else "") + eol.join(lines)


LOGIN_ROW = "Example Login|1000000001,Login,Personal,,URL|2|https://example.com,Username|7|user1,Password|8|pw-one,"


class BannerAndEncodingTests(unittest.TestCase):
    def test_banner_present_is_skipped(self):
        result = parse_text(make_file(LOGIN_ROW))
        self.assertTrue(result.banner_present)
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0].line_number, 2)
        self.assertEqual(result.warnings, [])

    def test_banner_absent_first_line_is_data(self):
        result = parse_text(make_file(LOGIN_ROW, banner=False))
        self.assertFalse(result.banner_present)
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0].line_number, 1)
        self.assertEqual(result.warnings, [])  # absence is a notice, not a warning
        self.assertEqual(len(result.notices), 1)

    def test_bom_present(self):
        result = parse_text(make_file(LOGIN_ROW, bom=True))
        self.assertTrue(result.banner_present)
        self.assertEqual(result.records[0].title, "Example Login")

    def test_lf_and_trailing_newline(self):
        result = parse_text(make_file(LOGIN_ROW, LOGIN_ROW, eol="\n") + "\n")
        self.assertEqual(len(result.records), 2)

    def test_banner_variants(self):
        self.assertTrue(is_banner("mSecure6 CSV export file"))
        self.assertTrue(is_banner("mSecure6 CSV export file,,,,"))
        self.assertTrue(is_banner("msecure CSV Export File"))
        self.assertFalse(is_banner("mSecure6 CSV export file|123,Login,,,"))


class ColumnTests(unittest.TestCase):
    def parse_one(self, row: str):
        result = parse_text(make_file(row))
        self.assertEqual(len(result.records), 1)
        return result.records[0], result

    def test_basic_login_columns(self):
        rec, _ = self.parse_one(LOGIN_ROW)
        self.assertEqual(rec.title, "Example Login")
        self.assertEqual(rec.record_id, "1000000001")
        self.assertEqual(rec.template, "Login")
        self.assertEqual(rec.tags, ["Personal"])
        self.assertEqual(rec.note, "")
        self.assertEqual([(f.label, f.type_id, f.value) for f in rec.fields], [
            ("URL", 2, "https://example.com"),
            ("Username", 7, "user1"),
            ("Password", 8, "pw-one"),
        ])

    def test_title_with_comma_is_quoted(self):
        rec, _ = self.parse_one('"Shop, Inc|42",Login,,,Username|7|u,')
        self.assertEqual(rec.title, "Shop, Inc")
        self.assertEqual(rec.record_id, "42")

    def test_title_trailing_space_before_id_trimmed(self):
        rec, _ = self.parse_one("Portal |77,Login,,,")
        self.assertEqual(rec.title, "Portal")

    def test_title_without_id_is_a_notice(self):
        rec, result = self.parse_one("Netflix,Login,,,Username|7|u")
        self.assertEqual(rec.title, "Netflix")
        self.assertIsNone(rec.record_id)
        self.assertEqual(result.warnings, [])
        self.assertTrue(any("record ID" in n.message for n in result.notices))

    def test_title_containing_pipe_and_non_numeric_tail(self):
        self.assertEqual(split_title("A|B"), ("A|B", None))
        self.assertEqual(split_title("A|B|99"), ("A|B", "99"))

    def test_note_with_comma_is_quoted(self):
        rec, _ = self.parse_one('Note Item|5,Secure Note,,"first, second",,,')
        self.assertEqual(rec.note, "first, second")

    def test_multiline_note_escaped_newlines(self):
        rec, _ = self.parse_one("Multi|6,Secure Note,,line one \\n\\nline three\\nline four ,,,")
        self.assertEqual(rec.note, "line one \n\nline three\nline four ")

    def test_multiline_quoted_note_with_comma(self):
        rec, _ = self.parse_one('Multi|7,Secure Note,,"a, b\\nc\\n\\n",,,,')
        self.assertEqual(rec.note, "a, b\nc\n\n")

    def test_value_with_pipe_keeps_extra_pipes(self):
        rec, _ = self.parse_one("Piped|8,Login,,,Password|8|ab|6|cd,")
        self.assertEqual(rec.fields[0].value, "ab|6|cd")
        self.assertEqual(rec.fields[0].type_id, 8)

    def test_value_with_double_quote(self):
        # ASSUMED RFC 4180 doubling; not yet confirmed by the sample.
        rec, _ = self.parse_one('Quoted|9,Login,,,"Password|8|say ""hi"", ok"')
        self.assertEqual(rec.fields[0].value, 'say "hi", ok')

    def test_whole_entry_quoted_with_comma_in_label(self):
        rec, _ = self.parse_one('Entry|10,Login,,,"First, Last |0|Some text"')
        f = rec.fields[0]
        self.assertEqual((f.label, f.type_id, f.value), ("First, Last", 0, "Some text"))

    def test_multiple_tags(self):
        rec, _ = self.parse_one('Tagged|11,Login,"alpha,beta, gamma",,')
        self.assertEqual(rec.tags, ["alpha", "beta", "gamma"])

    def test_no_tags_and_empty_note(self):
        rec, _ = self.parse_one("Bare|12,Login,,,,,,")
        self.assertEqual(rec.tags, [])
        self.assertEqual(rec.note, "")
        self.assertEqual(rec.fields, [])

    def test_empty_field_values_are_parsed_not_dropped(self):
        # Dropping empty values is the converter's job, not the parser's.
        rec, _ = self.parse_one("Empties|13,Membership,,,Name|0|,Date|10|,")
        self.assertEqual([(f.label, f.type_id, f.value) for f in rec.fields], [("Name", 0, ""), ("Date", 10, "")])

    def test_trailing_empty_columns_ignored(self):
        rec, result = self.parse_one("Pad|14,Login,,,Username|7|u,,,,,,")
        self.assertEqual(len(rec.fields), 1)
        self.assertEqual(result.warnings, [])

    def test_short_row_padded(self):
        rec, _ = self.parse_one("Short|15,Login")
        self.assertEqual(rec.note, "")
        self.assertEqual(rec.tags, [])


class FieldEntryTests(unittest.TestCase):
    def test_all_known_type_ids(self):
        for type_id in range(14):
            entry = parse_field_entry(f"Label|{type_id}|v")
            self.assertEqual(entry.type_id, type_id)

    def test_unknown_type_id_preserved(self):
        entry = parse_field_entry("Mystery|99|v")
        self.assertEqual((entry.type_id, entry.value), (99, "v"))

    def test_label_and_type_only(self):
        entry = parse_field_entry("Label|3")
        self.assertEqual((entry.label, entry.type_id, entry.value), ("Label", 3, ""))

    def test_non_numeric_type(self):
        entry = parse_field_entry("Label|abc|v")
        self.assertIsNone(entry.type_id)

    def test_no_pipe_is_unparseable(self):
        self.assertIsNone(parse_field_entry("just text"))


class AssemblyTests(unittest.TestCase):
    def test_one_line_per_record(self):
        notices, warnings = [], []
        recs = assemble_records([LOGIN_ROW, LOGIN_ROW], 2, warnings, notices)
        self.assertEqual(len(recs), 2)
        self.assertEqual(notices, [])

    def test_leading_backslash_n_continuation(self):
        # The unconfirmed third-party quirk: real break + literal \n.
        text = make_file("Quirk|20,Secure Note,,first line", "\\nsecond line,,,", LOGIN_ROW)
        result = parse_text(text)
        self.assertEqual(len(result.records), 2)
        self.assertEqual(result.records[0].note, "first line\nsecond line")
        self.assertEqual(len(result.notices), 1)

    def test_quoted_real_newline_continuation(self):
        text = make_file('Quoted|21,Secure Note,,"first line', 'second, line",,,', LOGIN_ROW)
        result = parse_text(text)
        self.assertEqual(len(result.records), 2)
        self.assertEqual(result.records[0].note, "first line\nsecond, line")

    def test_blank_lines_skipped(self):
        result = parse_text(make_file(LOGIN_ROW, "", LOGIN_ROW))
        self.assertEqual(len(result.records), 2)


class UnescapedLineBreakTests(unittest.TestCase):
    """Real, unquoted line breaks inside a note (seen in a full export)."""

    def test_continuation_lines_without_id_join_the_record(self):
        text = make_file(
            "Raw|40,Login,,note start",
            "middle line",
            "",
            "end line,URL|2|https://x.example,Username|7|u",
            LOGIN_ROW,
        )
        result = parse_text(text)
        self.assertEqual(len(result.records), 2)
        rec = result.records[0]
        self.assertEqual(rec.note, "note start\nmiddle line\n\nend line")
        self.assertEqual([f.type_id for f in rec.fields], [2, 7])
        self.assertEqual(rec.template, "Login")
        self.assertEqual(result.warnings, [])
        self.assertEqual(len(result.notices), 2)

    def test_mixed_lf_inside_crlf_file(self):
        # Real LF characters inside a CRLF file.
        text = make_file("Raw|41,Secure Note,,a\nb\nc,,", LOGIN_ROW)
        result = parse_text(text)
        self.assertEqual(len(result.records), 2)
        self.assertEqual(result.records[0].note, "a\nb\nc")
        self.assertEqual(result.line_endings, {"CRLF": 2, "LF": 2, "CR": 0})

    def test_lf_records_with_bare_cr_inside_note(self):
        # The layout of the full export: LF ends records, bare CR inside notes.
        text = make_file("Raw|42,Secure Note,,one\rtwo\r\rthree,,", LOGIN_ROW, eol="\n") + "\n"
        result = parse_text(text)
        self.assertEqual(len(result.records), 2)
        self.assertEqual(result.records[0].note, "one\ntwo\n\nthree")
        self.assertEqual(result.line_endings, {"CRLF": 0, "LF": 3, "CR": 3})
        self.assertEqual(result.warnings, [])

    def test_trailing_blank_lines_not_added_to_last_record(self):
        result = parse_text(make_file(LOGIN_ROW, "", ""))
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0].fields[-1].value, "pw-one")

    def test_quoted_title_with_comma_starts_record(self):
        result = parse_text(make_file(LOGIN_ROW, '"Shop, Inc|42",Login,,,Username|7|u'))
        self.assertEqual(len(result.records), 2)

    def test_without_ids_each_line_is_a_record(self):
        result = parse_text(make_file("A,Login,,,Username|7|u", "B,Login,,,Username|7|v"))
        self.assertEqual(len(result.records), 2)

    def test_field_entry_in_template_column_warns(self):
        # No IDs, so assembly cannot rescue this line; the parser must warn.
        result = parse_text(make_file("A,Login,,,", 'tail,"URL|2|https://zz.example/?t=zz-token-zz"', banner=False))
        self.assertTrue(any("template column" in w.message for w in result.warnings))
        for w in result.warnings:
            self.assertNotIn("zz-token-zz", str(w))


class MalformedTests(unittest.TestCase):
    SECRET = "zz-secret-value-zz"

    def test_unclosed_quote_warns_without_values(self):
        text = make_file(f'Broken|30,Login,,"{self.SECRET},Password|8|{self.SECRET}')
        result = parse_text(text)
        self.assertTrue(result.warnings)
        for w in result.warnings + result.notices:
            self.assertNotIn(self.SECRET, str(w))
            self.assertNotIn("Broken", str(w))

    def test_unparsed_column_kept_and_warned(self):
        result = parse_text(make_file(f"Odd|31,Login,,,{self.SECRET},"))
        rec = result.records[0]
        self.assertEqual(rec.unparsed_columns, [self.SECRET])
        self.assertEqual(len(result.warnings), 1)
        self.assertNotIn(self.SECRET, str(result.warnings[0]))

    def test_missing_template_skips_with_warning(self):
        result = parse_text(make_file(f"{self.SECRET}|32"))
        self.assertEqual(result.records, [])
        self.assertEqual(len(result.warnings), 1)
        self.assertNotIn(self.SECRET, str(result.warnings[0]))


if __name__ == "__main__":
    unittest.main()
