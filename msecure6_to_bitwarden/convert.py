"""Map parsed mSecure records to Bitwarden's unencrypted JSON import format.

Input: ``ParsedRecord`` objects from ``parser.py``.
Output: a dict ready for ``json.dump`` plus value-free statistics.

Target schema
-------------
Verified on Bitwarden's "Import from a Custom File" help page:
top-level ``folders`` and ``items``; folder ``{id, name}``; item keys
``id, organizationId, folderId, type, reprompt, name, notes, favorite,
fields, login|secureNote|card|identity, collectionIds``; item types
1 login, 2 secure note, 3 card, 4 identity; ``login.uris`` entries
``{match: null, uri}``; custom field type 0 (text).

NOT on that page, taken from Bitwarden's own export format and to be
confirmed by a test import: the ``card`` key names, ``expMonth`` as
"1".."12" and ``expYear`` as a 4-digit string, the brand strings, custom
field type 1 (hidden), and the top-level ``"encrypted": false`` flag.

Mapping rules (from the project brief)
--------------------------------------
* ``Login`` -> Login. First URL/username/password/OTP fill the standard
  slots; every URL becomes a URI; extra usernames/passwords become fields.
* ``Credit Card`` -> Card, with brand detection and expiry parsing.
* ``Secure Note`` -> Secure note.
* Any other template WITH a URL/username/password/OTP field -> Login,
  plus a text field ``mSecure type`` holding the template name.
* Any other template -> Secure note, every field as a custom field, plus
  ``mSecure type``.

Data-loss policy
----------------
Nothing that carries data is dropped silently. The only things discarded
are field entries whose value is empty (see ``_is_empty``), and those are
counted in the statistics. Anything that cannot go into a standard slot
becomes a custom field; items that needed a fallback are counted.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .parser import FieldEntry, ParsedRecord, ParseWarning

# ---------------------------------------------------------------------------
# mSecure field type IDs
# ---------------------------------------------------------------------------
# Official (mSecure support): 0, 1, 2, 7, 8. The rest come from a
# third-party README; 3, 9, 10, 11 and 12 also appear in the sanitized
# sample with labels consistent with this table.

MS_TEXT = 0
MS_TEXT_NO_AUTOCORRECT = 1
MS_URL = 2
MS_ALPHANUMERIC = 3
MS_PHONE = 4
MS_EMAIL = 5
MS_NUMBER = 6
MS_USERNAME = 7
MS_PASSWORD = 8
MS_SENSITIVE_NUMBER = 9
MS_DATE = 10
MS_MONTH_YEAR = 11
MS_CARD_NUMBER = 12
MS_OTP = 13

KNOWN_TYPE_IDS = set(range(14))

#: Readable names, used as a custom field's name when its label is empty.
TYPE_NAMES = {
    MS_TEXT: "Text",
    MS_TEXT_NO_AUTOCORRECT: "Text",
    MS_URL: "URL",
    MS_ALPHANUMERIC: "Alphanumeric",
    MS_PHONE: "Phone",
    MS_EMAIL: "Email",
    MS_NUMBER: "Number",
    MS_USERNAME: "Username",
    MS_PASSWORD: "Password",
    MS_SENSITIVE_NUMBER: "Sensitive number",
    MS_DATE: "Date",
    MS_MONTH_YEAR: "Month/Year",
    MS_CARD_NUMBER: "Card number",
    MS_OTP: "One-time password",
}

#: Types whose value is a secret. When they become custom fields they are
#: written as hidden fields so Bitwarden masks them.
SECRET_TYPES = {MS_PASSWORD, MS_SENSITIVE_NUMBER, MS_CARD_NUMBER, MS_OTP}

#: Types that make an "other" template a Login rather than a secure note.
LOGIN_SIGNAL_TYPES = {MS_URL, MS_USERNAME, MS_PASSWORD, MS_OTP}

# ---------------------------------------------------------------------------
# Bitwarden constants
# ---------------------------------------------------------------------------

BW_LOGIN, BW_SECURE_NOTE, BW_CARD, BW_IDENTITY = 1, 2, 3, 4
BW_FIELD_TEXT, BW_FIELD_HIDDEN = 0, 1

BW_TYPE_NAMES = {BW_LOGIN: "login", BW_SECURE_NOTE: "secure note", BW_CARD: "card", BW_IDENTITY: "identity"}

#: mSecure's built-in template names (reported list, plus "Unassigned",
#: seen in a real export). Only these may be printed by name in the
#: summary: a custom template name is user-chosen text, and a misparsed
#: row can put any value into the template column, so other names are
#: shown anonymised. Compared case-insensitively.
BUILTIN_TEMPLATES = {
    name.lower()
    for name in (
        "Login", "Credit Card", "Secure Note", "Bank Account", "Birthdays", "Calling Card",
        "Clothes Size", "Combination", "Drivers License", "Email Account", "Frequent Flyer",
        "Identity", "Insurance Info", "Membership", "Outdoor License", "Passport", "Prescription",
        "Registration Code", "Reward Program", "Router Settings", "Social Security",
        "Software License", "Vehicle Info", "Voice Mail", "Unassigned",
    )
}

TEMPLATE_LOGIN = "login"
TEMPLATE_CARD = "credit card"
TEMPLATE_NOTE = "secure note"

FIELD_NAME_MSECURE_TYPE = "mSecure type"
FIELD_NAME_TAGS = "Tags"

# Card slot detection works on labels, compared case-insensitively after
# trimming. Exact matches only: a substring rule such as "contains name"
# would wrongly put a "Bank Name" field into the cardholder slot.
CARDHOLDER_LABELS = {"name", "name on card", "cardholder", "cardholder name", "card holder", "card holder name"}
CARD_CODE_LABELS = {
    "security code", "cvv", "cvv2", "cvc", "cvc2", "cid", "csc",
    "verification code", "card security code", "card verification code",
}
EXPIRY_LABEL_HINT = "expir"  # matches "Expiration Date", "Expiry", "Expires"


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


@dataclass
class ConversionStats:
    """Counts for the end-of-run summary. Holds no data values."""

    items_by_bw_type: Counter = field(default_factory=Counter)
    items_by_template: Counter = field(default_factory=Counter)
    fields_by_type_id: Counter = field(default_factory=Counter)
    empty_fields_dropped: int = 0
    #: Number of ITEMS that needed at least one fallback.
    items_with_fallback: int = 0
    #: Fallbacks broken down by kind, e.g. "unparseable expiry".
    fallback_kinds: Counter = field(default_factory=Counter)


@dataclass
class ConversionResult:
    document: dict
    stats: ConversionStats
    warnings: List[ParseWarning]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _is_empty(value: str) -> bool:
    """True if a field value carries no data.

    Decision (see the project brief): entries with an empty value are
    dropped even when they carry a meaningful label. mSecure templates
    write every slot of the template (e.g. ``Name|0|``) whether or not the
    user filled it in, so keeping them would add many empty fields per item.
    A bare label stores nothing the user typed, so no data is lost.
    """
    return value.strip() == ""


def _field_name(entry: FieldEntry) -> str:
    """Custom field name: the mSecure label, or a type name if unlabeled."""
    if entry.label:
        return entry.label
    return TYPE_NAMES.get(entry.type_id, "Field") if entry.type_id is not None else "Field"


def _custom_field(name: str, value: str, hidden: bool = False) -> dict:
    return {"name": name, "value": value, "type": BW_FIELD_HIDDEN if hidden else BW_FIELD_TEXT, "linkedId": None}


def _entry_as_field(entry: FieldEntry) -> dict:
    """Default mapping for an entry that did not land in a standard slot."""
    return _custom_field(_field_name(entry), entry.value, hidden=entry.type_id in SECRET_TYPES)


def new_id() -> str:
    """UUIDv4 string, used for every folder and item ID."""
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Credit card helpers
# ---------------------------------------------------------------------------

# Ordered list of (brand, predicate on the digit string). Order matters:
# more specific prefixes come first. Ranges follow the issuers' published
# IIN tables.
_BRAND_RULES: List[Tuple[str, Callable[[str], bool]]] = [
    ("Amex", lambda d: d[:2] in ("34", "37")),
    ("Diners Club", lambda d: d[:2] in ("36", "38", "39") or "300" <= d[:3] <= "305"),
    ("JCB", lambda d: "3528" <= d[:4] <= "3589"),
    ("Discover", lambda d: d[:4] == "6011" or d[:2] == "65" or "644" <= d[:3] <= "649"),
    ("UnionPay", lambda d: d[:2] == "62"),
    ("Mastercard", lambda d: "51" <= d[:2] <= "55" or "2221" <= d[:4] <= "2720"),
    ("Visa", lambda d: d[:1] == "4"),
]


def card_digits(number: str) -> Optional[str]:
    """Strip spaces and dashes from a card number.

    Returns None if anything other than digits, spaces and dashes is
    present, in which case the caller stores the number exactly as typed.
    Only formatting characters are removed, so no data is lost.
    """
    compact = re.sub(r"[\s-]", "", number)
    return compact if compact.isdigit() else None


def detect_brand(digits: str) -> Optional[str]:
    """Bitwarden brand string for a card number, or None if unknown.

    Numbers shorter than 12 digits are not real card numbers (and the
    string-range comparisons below would misfire on them), so no brand.
    """
    if len(digits) < 12:
        return None
    for brand, rule in _BRAND_RULES:
        if rule(digits):
            return brand
    return None


_EXPIRY_MONTH_FIRST = re.compile(r"^\s*(\d{1,2})\s*[/-]\s*(\d{2}|\d{4})\s*$")  # MM/YY, MM/YYYY
_EXPIRY_YEAR_FIRST = re.compile(r"^\s*(\d{4})-(\d{1,2})(?:-\d{1,2})?\s*$")  # YYYY-MM[-DD]


def parse_expiry(value: str) -> Optional[Tuple[str, str]]:
    """Parse an expiry into Bitwarden's (expMonth, expYear) strings.

    Accepted: ``MM/YY``, ``MM/YYYY``, ``YYYY-MM`` and ``YYYY-MM-DD``
    (``-`` also accepted in place of ``/`` for the first two). Two-digit
    years are read as 20YY. Bitwarden stores the month without a leading
    zero ("9", not "09"). Returns None for anything else.
    """
    match = _EXPIRY_MONTH_FIRST.match(value)
    if match:
        month, year = match.group(1), match.group(2)
    else:
        match = _EXPIRY_YEAR_FIRST.match(value)
        if not match:
            return None
        year, month = match.group(1), match.group(2)
    if len(year) == 2:
        year = "20" + year
    if not 1 <= int(month) <= 12:
        return None
    return str(int(month)), year


# ---------------------------------------------------------------------------
# Per-type builders
# ---------------------------------------------------------------------------


@dataclass
class _ItemDraft:
    """Mutable state while one item is being built."""

    bw_type: int
    body: dict  # the login / card / secureNote object
    fields: List[dict] = field(default_factory=list)
    fallbacks: List[str] = field(default_factory=list)


def _build_login(entries: List[FieldEntry]) -> _ItemDraft:
    """Login: first username/password/OTP fill the slots; all URLs become URIs."""
    login = {"uris": [], "username": None, "password": None, "totp": None}
    draft = _ItemDraft(BW_LOGIN, login)
    slot_for_type = {MS_USERNAME: "username", MS_PASSWORD: "password", MS_OTP: "totp"}
    for entry in entries:
        if entry.type_id == MS_URL:
            login["uris"].append({"match": None, "uri": entry.value.strip()})
            continue
        slot = slot_for_type.get(entry.type_id)
        if slot and login[slot] is None:
            login[slot] = entry.value
            continue
        draft.fields.append(_entry_as_field(entry))
    return draft


def _build_card(entries: List[FieldEntry]) -> _ItemDraft:
    """Card: number, expiry, cardholder and code into slots; rest as fields."""
    card = {"cardholderName": None, "brand": None, "number": None, "expMonth": None, "expYear": None, "code": None}
    draft = _ItemDraft(BW_CARD, card)
    for entry in entries:
        label = entry.label.strip().lower()
        if entry.type_id == MS_CARD_NUMBER and card["number"] is None:
            digits = card_digits(entry.value)
            card["number"] = digits if digits is not None else entry.value
            card["brand"] = detect_brand(digits) if digits else None
            continue
        is_expiry = entry.type_id == MS_MONTH_YEAR or (EXPIRY_LABEL_HINT in label and entry.type_id in (MS_DATE, MS_TEXT, MS_TEXT_NO_AUTOCORRECT, None))
        if is_expiry and card["expMonth"] is None:
            parsed = parse_expiry(entry.value)
            if parsed:
                card["expMonth"], card["expYear"] = parsed
            else:
                draft.fields.append(_entry_as_field(entry))
                draft.fallbacks.append("unparseable card expiry")
            continue
        if label in CARD_CODE_LABELS and card["code"] is None:
            card["code"] = entry.value
            continue
        if label in CARDHOLDER_LABELS and card["cardholderName"] is None:
            card["cardholderName"] = entry.value
            continue
        draft.fields.append(_entry_as_field(entry))
    return draft


def _build_note(entries: List[FieldEntry]) -> _ItemDraft:
    """Secure note: every entry becomes a custom field."""
    draft = _ItemDraft(BW_SECURE_NOTE, {"type": 0})
    draft.fields.extend(_entry_as_field(e) for e in entries)
    return draft


def choose_builder(template: str, entries: List[FieldEntry]) -> Tuple[Callable[[List[FieldEntry]], _ItemDraft], bool]:
    """Pick the builder for a template.

    Returns (builder, is_other_template). ``is_other_template`` is True when
    the template is not Login/Credit Card/Secure Note, in which case the
    item also gets an ``mSecure type`` field. Template names are compared
    case-insensitively because custom templates are user-named.
    """
    name = template.strip().lower()
    if name == TEMPLATE_LOGIN:
        return _build_login, False
    if name == TEMPLATE_CARD:
        return _build_card, False
    if name == TEMPLATE_NOTE:
        return _build_note, False
    if any(e.type_id in LOGIN_SIGNAL_TYPES for e in entries):
        return _build_login, True
    return _build_note, True


# ---------------------------------------------------------------------------
# Record -> item
# ---------------------------------------------------------------------------


def convert_record(
    record: ParsedRecord, stats: ConversionStats, warnings: List[ParseWarning], folder_id: Optional[str]
) -> dict:
    """Convert one parsed record into a Bitwarden item dict."""
    stats.items_by_template[record.template] += 1

    entries: List[FieldEntry] = []
    for entry in record.fields:
        stats.fields_by_type_id[entry.type_id if entry.type_id is not None else "non-numeric"] += 1
        if _is_empty(entry.value):
            stats.empty_fields_dropped += 1
            continue
        if entry.type_id is not None and entry.type_id not in KNOWN_TYPE_IDS:
            # Preserved as plain text by _entry_as_field (not in SECRET_TYPES).
            warnings.append(ParseWarning(record.record_number, record.line_number, "unknown field type; kept as text field", entry.type_id))
        entries.append(entry)

    builder, is_other = choose_builder(record.template, entries)
    draft = builder(entries)

    if is_other:
        draft.fields.insert(0, _custom_field(FIELD_NAME_MSECURE_TYPE, record.template))
    if record.tags:
        draft.fields.append(_custom_field(FIELD_NAME_TAGS, ", ".join(record.tags)))
    for raw in record.unparsed_columns:
        draft.fields.append(_custom_field("Unparsed field", raw))
        draft.fallbacks.append("unparsed column")
    if any(e.type_id is None or e.type_id not in KNOWN_TYPE_IDS for e in entries):
        draft.fallbacks.append("unknown field type")

    name = record.title
    if not name:
        name = f"Untitled mSecure item {record.record_number}"
        draft.fallbacks.append("missing title")
        warnings.append(ParseWarning(record.record_number, record.line_number, "record has no title; placeholder name used"))

    for kind in draft.fallbacks:
        stats.fallback_kinds[kind] += 1
    if draft.fallbacks:
        stats.items_with_fallback += 1
        if "unparseable card expiry" in draft.fallbacks:
            warnings.append(ParseWarning(record.record_number, record.line_number, "card expiry not recognised; kept as custom field"))
    stats.items_by_bw_type[BW_TYPE_NAMES[draft.bw_type]] += 1

    item = {
        "id": new_id(),
        "organizationId": None,
        "folderId": folder_id,
        "type": draft.bw_type,
        "reprompt": 0,
        "name": name,
        # Newlines are real "\n" characters here; json.dump escapes them.
        "notes": record.note if record.note.strip() else None,
        "favorite": False,
        "fields": draft.fields,
        "collectionIds": None,
    }
    body_key = {BW_LOGIN: "login", BW_SECURE_NOTE: "secureNote", BW_CARD: "card"}[draft.bw_type]
    item[body_key] = draft.body
    return item


def convert_records(records: List[ParsedRecord], folder_by_type: bool = False) -> ConversionResult:
    """Convert all records into a Bitwarden import document."""
    stats = ConversionStats()
    warnings: List[ParseWarning] = []
    folders: Dict[str, dict] = {}  # template name -> folder dict, insertion ordered

    items = []
    for record in records:
        folder_id = None
        if folder_by_type:
            if record.template not in folders:
                folders[record.template] = {"id": new_id(), "name": record.template}
            folder_id = folders[record.template]["id"]
        items.append(convert_record(record, stats, warnings, folder_id))

    document = {"encrypted": False, "folders": list(folders.values()), "items": items}
    return ConversionResult(document=document, stats=stats, warnings=warnings)
