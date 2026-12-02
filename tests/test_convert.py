"""Tests for msecure6_to_bitwarden.convert. Synthetic data only."""

import json
import unittest

from msecure6_to_bitwarden.convert import (
    BW_CARD,
    BW_FIELD_HIDDEN,
    BW_FIELD_TEXT,
    BW_LOGIN,
    BW_SECURE_NOTE,
    convert_records,
    detect_brand,
    parse_expiry,
)
from msecure6_to_bitwarden.parser import FieldEntry, ParsedRecord, parse_text


def record(template: str, fields=(), title: str = "Item", tags=(), note: str = "", unparsed=()) -> ParsedRecord:
    return ParsedRecord(
        record_number=1,
        line_number=2,
        title=title,
        record_id="1",
        template=template,
        tags=list(tags),
        note=note,
        fields=[FieldEntry(label, type_id, value) for label, type_id, value in fields],
        unparsed_columns=list(unparsed),
    )


def convert_one(rec: ParsedRecord, **kwargs):
    result = convert_records([rec], **kwargs)
    return result.document["items"][0], result


def fields_by_name(item):
    return {f["name"]: f for f in item["fields"]}


class LoginTests(unittest.TestCase):
    def test_standard_slots_and_all_urls(self):
        item, _ = convert_one(record("Login", [
            ("URL", 2, "https://a.example"),
            ("Username", 7, "first-user"),
            ("Password", 8, "first-pass"),
            ("Alt URL", 2, "https://b.example"),
            ("Code", 13, "otpauth://totp/x?secret=ABC"),
        ]))
        self.assertEqual(item["type"], BW_LOGIN)
        login = item["login"]
        self.assertEqual([u["uri"] for u in login["uris"]], ["https://a.example", "https://b.example"])
        self.assertTrue(all(u["match"] is None for u in login["uris"]))
        self.assertEqual((login["username"], login["password"]), ("first-user", "first-pass"))
        self.assertEqual(login["totp"], "otpauth://totp/x?secret=ABC")
        self.assertNotIn("secureNote", item)

    def test_extra_usernames_and_passwords_become_fields(self):
        item, _ = convert_one(record("Login", [
            ("Username", 7, "u1"), ("Password", 8, "p1"),
            ("Second user", 7, "u2"), ("Old password", 8, "p2"), ("PIN", 9, "1234"),
        ]))
        f = fields_by_name(item)
        self.assertEqual((f["Second user"]["value"], f["Second user"]["type"]), ("u2", BW_FIELD_TEXT))
        self.assertEqual((f["Old password"]["value"], f["Old password"]["type"]), ("p2", BW_FIELD_HIDDEN))
        self.assertEqual(f["PIN"]["type"], BW_FIELD_HIDDEN)

    def test_tags_note_and_empty_fields(self):
        item, result = convert_one(record(
            "Login", [("URL", 2, ""), ("Username", 7, "u"), ("Password", 8, "")],
            tags=["a", "b"], note="line1\nline2",
        ))
        self.assertEqual(item["notes"], "line1\nline2")
        self.assertEqual(fields_by_name(item)["Tags"]["value"], "a, b")
        self.assertEqual(item["login"]["uris"], [])
        self.assertIsNone(item["login"]["password"])
        self.assertEqual(result.stats.empty_fields_dropped, 2)

    def test_empty_note_is_null(self):
        item, _ = convert_one(record("Login", note=""))
        self.assertIsNone(item["notes"])

    def test_pipe_in_password_survives(self):
        rec = parse_text("mSecure6 CSV export file\r\nX|1,Login,,,Password|8|ab|6|cd").records[0]
        item, _ = convert_one(rec)
        self.assertEqual(item["login"]["password"], "ab|6|cd")


class CardTests(unittest.TestCase):
    def card(self, expiry_label="Expiration Date", expiry_type=11, expiry="09/2027", number="4111 1111 1111 1111"):
        return record("Credit Card", [
            ("Card No.", 12, number),
            (expiry_label, expiry_type, expiry),
            ("Name", 0, "Test Holder"),
            ("Security Code", 9, "123"),
            ("PIN", 9, "9999"),
            ("Bank Name", 0, "Test Bank"),
        ])

    def test_card_slots(self):
        item, result = convert_one(self.card())
        self.assertEqual(item["type"], BW_CARD)
        card = item["card"]
        self.assertEqual(card["number"], "4111111111111111")
        self.assertEqual(card["brand"], "Visa")
        self.assertEqual((card["expMonth"], card["expYear"]), ("9", "2027"))
        self.assertEqual(card["cardholderName"], "Test Holder")
        self.assertEqual(card["code"], "123")
        f = fields_by_name(item)
        self.assertEqual(f["PIN"]["type"], BW_FIELD_HIDDEN)
        self.assertEqual(f["Bank Name"]["value"], "Test Bank")  # not mistaken for cardholder
        self.assertEqual(result.stats.items_with_fallback, 0)

    def test_expiry_formats(self):
        cases = {"09/27": ("9", "2027"), "9/2027": ("9", "2027"), "2027-09": ("9", "2027"),
                 "2027-09-30": ("9", "2027"), "12-28": ("12", "2028")}
        for text, expected in cases.items():
            self.assertEqual(parse_expiry(text), expected, text)
        for bad in ("13/2027", "Sept 2027", "", "2027"):
            self.assertIsNone(parse_expiry(bad), bad)

    def test_expiry_by_label_with_date_type(self):
        item, _ = convert_one(self.card(expiry_label="Expires", expiry_type=10, expiry="2028-01-31"))
        self.assertEqual((item["card"]["expMonth"], item["card"]["expYear"]), ("1", "2028"))

    def test_unparseable_expiry_kept_as_field(self):
        item, result = convert_one(self.card(expiry="end of 2027"))
        self.assertIsNone(item["card"]["expMonth"])
        self.assertEqual(fields_by_name(item)["Expiration Date"]["value"], "end of 2027")
        self.assertEqual(result.stats.items_with_fallback, 1)
        self.assertEqual(len(result.warnings), 1)
        self.assertNotIn("2027", str(result.warnings[0]))

    def test_non_numeric_card_number_kept_verbatim(self):
        item, _ = convert_one(self.card(number="see paper file"))
        self.assertEqual(item["card"]["number"], "see paper file")
        self.assertIsNone(item["card"]["brand"])

    def test_brands(self):
        cases = {"4111111111111111": "Visa", "5555555555554444": "Mastercard", "2223003122003222": "Mastercard",
                 "378282246310005": "Amex", "6011111111111117": "Discover", "3056930009020004": "Diners Club",
                 "3566002020360505": "JCB", "6200000000000005": "UnionPay", "9999999999999999": None, "4111": None}
        for number, brand in cases.items():
            self.assertEqual(detect_brand(number), brand, number)


class OtherTemplateTests(unittest.TestCase):
    def test_secure_note(self):
        item, _ = convert_one(record("Secure Note", [("Text", 0, "a"), ("", 0, "b")], note="n"))
        self.assertEqual(item["type"], BW_SECURE_NOTE)
        self.assertEqual(item["secureNote"], {"type": 0})
        self.assertEqual([(f["name"], f["value"]) for f in item["fields"]], [("Text", "a"), ("Text", "b")])
        self.assertNotIn("mSecure type", fields_by_name(item))

    def test_bank_account_falls_back_to_note(self):
        item, _ = convert_one(record("Bank Account", [("Account Number", 9, "000123"), ("Routing", 3, "0000")]))
        self.assertEqual(item["type"], BW_SECURE_NOTE)
        f = fields_by_name(item)
        self.assertEqual(f["mSecure type"]["value"], "Bank Account")
        self.assertEqual(f["Account Number"]["type"], BW_FIELD_HIDDEN)
        self.assertEqual(item["fields"][0]["name"], "mSecure type")

    def test_other_template_with_login_signal_becomes_login(self):
        item, _ = convert_one(record("Email Account", [("Username", 7, "u"), ("Server", 0, "imap.example")]))
        self.assertEqual(item["type"], BW_LOGIN)
        self.assertEqual(fields_by_name(item)["mSecure type"]["value"], "Email Account")

    def test_custom_template_name(self):
        item, result = convert_one(record("My Gym Locker", [("Combo", 6, "1-2-3")]))
        self.assertEqual(fields_by_name(item)["mSecure type"]["value"], "My Gym Locker")
        self.assertEqual(result.stats.items_by_template["My Gym Locker"], 1)

    def test_every_type_id_and_unknown(self):
        entries = [(f"F{t}", t, f"v{t}") for t in range(14)] + [("Mystery", 99, "v99")]
        item, result = convert_one(record("Custom", entries))
        f = fields_by_name(item)
        # Type 2 (URL), 7, 8, 13 make it a login; the rest are custom fields.
        self.assertEqual(item["type"], BW_LOGIN)
        self.assertEqual(f["Mystery"]["value"], "v99")
        self.assertEqual(f["Mystery"]["type"], BW_FIELD_TEXT)
        for t in (9, 12):
            self.assertEqual(f[f"F{t}"]["type"], BW_FIELD_HIDDEN)
        for t in (0, 1, 3, 4, 5, 6, 10, 11):
            self.assertEqual(f[f"F{t}"]["type"], BW_FIELD_TEXT)
        self.assertEqual(sum(result.stats.fields_by_type_id.values()), 15)
        self.assertEqual(result.stats.items_with_fallback, 1)
        self.assertEqual(result.warnings[0].type_id, 99)

    def test_unparsed_column_preserved(self):
        item, result = convert_one(record("Login", unparsed=["loose text"]))
        self.assertEqual(fields_by_name(item)["Unparsed field"]["value"], "loose text")
        self.assertEqual(result.stats.fallback_kinds["unparsed column"], 1)

    def test_missing_title_placeholder(self):
        item, result = convert_one(record("Login", title=""))
        self.assertTrue(item["name"].startswith("Untitled"))
        self.assertEqual(len(result.warnings), 1)


class DocumentTests(unittest.TestCase):
    RECORDS = [record("Login", title="A"), record("Bank Account", title="B"), record("Login", title="C")]
    REQUIRED_ITEM_KEYS = {"id", "organizationId", "folderId", "type", "reprompt", "name", "notes", "favorite", "fields"}
    BODY_KEY = {BW_LOGIN: "login", BW_SECURE_NOTE: "secureNote", BW_CARD: "card"}

    def check_document(self, doc):
        doc = json.loads(json.dumps(doc))  # must round-trip as JSON
        self.assertIn("folders", doc)
        self.assertIn("items", doc)
        folder_ids = {f["id"] for f in doc["folders"]}
        for item in doc["items"]:
            self.assertTrue(self.REQUIRED_ITEM_KEYS <= item.keys())
            present = {k for k in ("login", "secureNote", "card", "identity") if k in item}
            self.assertEqual(present, {self.BODY_KEY[item["type"]]})
            self.assertTrue(item["folderId"] is None or item["folderId"] in folder_ids)
        return doc

    def test_no_folders_by_default(self):
        doc = self.check_document(convert_records(self.RECORDS).document)
        self.assertEqual(doc["folders"], [])
        self.assertTrue(all(i["folderId"] is None for i in doc["items"]))

    def test_folder_by_type(self):
        doc = self.check_document(convert_records(self.RECORDS, folder_by_type=True).document)
        self.assertEqual([f["name"] for f in doc["folders"]], ["Login", "Bank Account"])
        self.assertEqual(doc["items"][0]["folderId"], doc["items"][2]["folderId"])
        self.assertNotEqual(doc["items"][0]["folderId"], doc["items"][1]["folderId"])

    def test_record_id_not_in_output(self):
        rec = parse_text("mSecure6 CSV export file\r\nNamed|987654321,Login,,,").records[0]
        text = json.dumps(convert_records([rec]).document)
        self.assertNotIn("987654321", text)


if __name__ == "__main__":
    unittest.main()
