# msecure6_to_bitwarden

An offline command line tool that converts an **mSecure 6 CSV export** into an
**unencrypted Bitwarden JSON** file for Bitwarden's "Bitwarden (json)" importer.

It exists because Bitwarden's built-in mSecure importer fails on mSecure 6
exports ("Cannot read properties of null (reading 'split')").

Python 3.9+, standard library only, no network access.

Tested on a real mSecure 6 export of about 1,100 items (logins, cards, secure
notes and several other templates), imported into Bitwarden with all items
present. mSecure does not document its CSV format, so other exports may contain
layouts this tool has not seen. Always use `--dry-run` first and check the item
count against mSecure.

## Usage

```bash
bin/msecure6_to_bitwarden EXPORT.csv --dry-run
```

```bash
bin/msecure6_to_bitwarden EXPORT.csv [-o OUTPUT] [--folder-by-type] [--force]
```

`python3 -m msecure6_to_bitwarden ...` works the same way from the project root.

| Option | Effect |
|---|---|
| `-o OUTPUT` | Output path. Default: the input path with `.csv` replaced by `.bitwarden.json`. |
| `--folder-by-type` | One Bitwarden folder per mSecure template (Login, Credit Card, ...). Default: no folders. |
| `--force` | Replace an existing output file. Without it the tool refuses. |
| `--dry-run` | Parse and convert, print the summary, write nothing. |

Exit codes: `0` everything converted cleanly; `1` output written but some
records produced warnings (read them before importing); `2` bad arguments,
unreadable input or unsafe output path, nothing written.

Recommended workflow:

1. Run with `--dry-run` and check the record count against mSecure.
2. Run for real, then import into a **throwaway** Bitwarden account first and
   spot-check a few items of each type.
3. Import into your real vault.
4. Securely delete both the CSV and the JSON (see below).

## Security rules

* The input is opened read-only. The output is created with mode `0600`.
* The tool refuses to write over the input file (including through a symlink)
  and refuses to replace an existing output without `--force`.
* Console output contains only counts, record numbers, line numbers and field
  type numbers, never titles, usernames, passwords, notes, URLs or values.
  Unexpected errors are reported by exception type only.
* No third-party runtime dependencies, no network calls, no telemetry.
* `.gitignore` blocks all `*.csv` and `*.json` except the synthetic fixture
  `tests/data/synthetic_export.csv`. Never commit a real or sanitized export.
* When finished, delete the CSV and JSON, empty the Trash, and make sure no
  backup or cloud-synced folder kept a copy. On SSDs a "secure erase" of a
  single file is not reliable; keep these files off synced folders entirely and
  rely on FileVault for at-rest protection.

## How records are mapped

| mSecure template | Bitwarden item |
|---|---|
| Login | Login. First username, password and one-time password fill the standard slots; every URL becomes a URI; extras become custom fields. |
| Credit Card | Card. Number (spaces/dashes removed), brand from the number prefix, expiry from `MM/YY`, `MM/YYYY`, `YYYY-MM` or `YYYY-MM-DD`, cardholder and security code by label. Anything else, including an unrecognised expiry, becomes a custom field. |
| Secure Note | Secure note; field entries become custom fields. |
| Other template with a URL, username, password or OTP field | Login, plus a custom field `mSecure type`. |
| Any other template (Bank Account, custom templates, ...) | Secure note with all fields as custom fields, plus `mSecure type`. |

* Passwords (8), sensitive numbers (9), card numbers (12) and OTPs (13) that
  do not land in a standard slot become **hidden** custom fields; everything
  else is a text field.
* Tags go into a text custom field named `Tags`.
* Field entries with an empty value are dropped (mSecure writes an empty slot
  for every unused template field). The summary counts them.
* Unknown field type numbers are kept as text fields and reported as warnings.
* The mSecure record ID (`Title|123456`) is not exported.

## Known limitations

* **mSecure publishes no format specification.** The parser is based on a
  small sanitized sample plus public reports. See the docstring at the top of
  `msecure6_to_bitwarden/parser.py` for which facts are confirmed and which are
  assumed.
* **Double quotes in values** are assumed to be escaped as `""` (standard CSV).
  This has not been confirmed against a real export.
* **A value that really contains a backslash followed by `n`** will be turned
  into a line break, because mSecure uses that same two-character sequence to
  mean "line break". No way to tell them apart is known.
* Attachments and images are not in the CSV export and cannot be migrated.
* Identity-style templates become secure notes, not Bitwarden Identity items.
* Some parts of the Bitwarden schema (card key names, month/year format, brand
  strings, hidden field type) come from Bitwarden's export format rather than
  its import documentation. A test import is the final check.

## Reporting problems

**Never post your export, the JSON, or any values from them in an issue.**
The `--dry-run` summary is designed to be safe to share: it contains only
counts, record and line numbers, field type numbers, and built-in template
names. Paste that, and describe the problem in terms of record numbers and
item types.

## Development

```bash
python3 -m unittest discover -s tests -t .
```

The tests are `unittest.TestCase` classes, so `python3 -m pytest` runs them too
if pytest is installed. All committed test data is synthetic. To check your own
sanitized sample (fake or dead-account data), save it as `tests/data/sample.csv`;
it is git-ignored, and the test that reads it asserts counts only.

Code layout:

* `msecure6_to_bitwarden/parser.py`: banner, record assembly, column and field splitting
* `msecure6_to_bitwarden/convert.py`: mapping to Bitwarden item dictionaries
* `msecure6_to_bitwarden/cli.py`: arguments, file safety, summary output

## License

MIT. See [LICENSE](LICENSE). Not affiliated with mSecure or Bitwarden.
