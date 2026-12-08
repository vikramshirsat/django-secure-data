import base64
import json
import tempfile
from datetime import date, datetime, timedelta
from datetime import timezone as dt_tz
from decimal import Decimal
from io import StringIO

from django.contrib import admin
from django.contrib.admin.models import LogEntry
from django.contrib.auth.models import User
from django.core import serializers
from django.core.exceptions import FieldError, ImproperlyConfigured, ValidationError
from django.core.management import CommandError, call_command
from django.db import IntegrityError, connection, models, transaction
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.test.utils import isolate_apps

from secure_fields import crypto
from secure_fields.checks import check_field_encryption_settings
from secure_fields.fields import BlindIndexField, EncryptedCharField

from .models import Customer

ENCRYPTED_COLUMNS = (
    "full_name", "email", "phone", "address", "date_of_birth", "loyalty_points",
    "credit_limit", "risk_score", "is_vip", "last_contacted", "preferences", "notes",
)  # fmt: skip


def config(keys=None, active="a1", blind=None, fallback=False):
    """Build a FIELD_ENCRYPTION setting with fresh random keys."""
    return {
        "KEYS": keys or {"a1": crypto.generate_key()},
        "ACTIVE_KEY_ID": active,
        "BLIND_INDEX_KEY": blind or crypto.generate_key(),
        "ALLOW_PLAINTEXT_FALLBACK": fallback,
    }


def raw_row(pk):
    """Return the row exactly as SQLite stores it (no decryption)."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM customers_customer WHERE id = %s", [pk])
        names = [col[0] for col in cursor.description]
        return dict(zip(names, cursor.fetchone()))


def make_customer(**extra):
    values = dict(full_name="Alice Johnson", email="alice@example.com")
    values.update(extra)
    return Customer.objects.create(**values)


# --------------------------------------------------------------------------------
@override_settings(FIELD_ENCRYPTION=config())
class CryptoTests(SimpleTestCase):
    CTX = "customers.customer.email"

    def test_round_trip_unicode(self):
        text = "नमस्ते 😀 café"
        token = crypto.encrypt_text(text, self.CTX)
        self.assertEqual(crypto.decrypt_text(token, self.CTX), text)

    def test_format_and_random_nonce(self):
        first = crypto.encrypt_text("same", self.CTX)
        second = crypto.encrypt_text("same", self.CTX)
        self.assertTrue(first.startswith("enc1$a1$"))
        self.assertNotEqual(first, second)

    def test_wrong_context_is_rejected(self):
        token = crypto.encrypt_text("secret", self.CTX)
        with self.assertRaises(crypto.DecryptionError):
            crypto.decrypt_text(token, "customers.customer.phone")

    def test_tampering_is_detected(self):
        token = crypto.encrypt_text("secret value", self.CTX)
        head, _, body = token.rpartition("$")
        flipped = body[:10] + ("A" if body[10] != "A" else "B") + body[11:]
        with self.assertRaises(crypto.DecryptionError):
            crypto.decrypt_text(f"{head}${flipped}", self.CTX)

    def test_truncated_and_malformed_values(self):
        for bad in ("enc1$a1$", "enc1$a1$AAAA", "enc1$a1", "enc1$a1$%%%%"):
            with self.assertRaises(crypto.DecryptionError):
                crypto.decrypt_text(bad, self.CTX)

    def test_unknown_key_id(self):
        token = crypto.encrypt_text("x", self.CTX).replace("$a1$", "$zz$", 1)
        with self.assertRaisesMessage(crypto.DecryptionError, "not configured"):
            crypto.decrypt_text(token, self.CTX)

    def test_plaintext_is_rejected_unless_fallback_is_on(self):
        with self.assertRaises(crypto.DecryptionError):
            crypto.decrypt_text("hello", self.CTX)
        with crypto.allow_plaintext_fallback():
            self.assertEqual(crypto.decrypt_text("hello", self.CTX), "hello")
        with override_settings(FIELD_ENCRYPTION=config(fallback=True)):
            self.assertEqual(crypto.decrypt_text("hello", self.CTX), "hello")

    def test_blind_index_is_deterministic_and_separated(self):
        digest = crypto.blind_index("alice@example.com", "app.model.email")
        self.assertEqual(len(digest), 64)
        self.assertEqual(
            digest, crypto.blind_index("alice@example.com", "app.model.email")
        )
        self.assertNotEqual(
            digest, crypto.blind_index("alice@example.com", "app.model.x")
        )
        with override_settings(FIELD_ENCRYPTION=config()):  # different blind key
            self.assertNotEqual(
                digest, crypto.blind_index("alice@example.com", "app.model.email")
            )

    def test_generate_key_is_256_bits(self):
        self.assertEqual(len(base64.urlsafe_b64decode(crypto.generate_key())), 32)


class ConfigurationTests(SimpleTestCase):
    def assertBad(self, cfg, message):
        with override_settings(FIELD_ENCRYPTION=cfg):
            with self.assertRaisesMessage(ImproperlyConfigured, message):
                crypto.get_keyring()

    def test_missing_setting(self):
        self.assertBad({}, "not defined")

    def test_empty_keys(self):
        self.assertBad({"KEYS": "", "ACTIVE_KEY_ID": "a1"}, "empty")

    def test_short_key(self):
        short = base64.urlsafe_b64encode(b"short").decode()
        self.assertBad(config(keys={"a1": short}), "exactly 32 bytes")

    def test_not_base64(self):
        self.assertBad(config(keys={"a1": "!!!not base64!!!"}), "not valid")

    def test_active_key_must_exist(self):
        self.assertBad(config(active="zz"), "ACTIVE_KEY_ID")

    def test_invalid_key_id(self):
        self.assertBad(config(keys={"bad id": crypto.generate_key()}), "invalid key id")

    def test_blind_key_must_differ_from_encryption_keys(self):
        shared = crypto.generate_key()
        self.assertBad(config(keys={"a1": shared}, blind=shared), "must differ")

    def test_string_format_with_two_keys(self):
        text = f"old:{crypto.generate_key()}, new:{crypto.generate_key()}"
        cfg = config(keys=text, active="new")
        with override_settings(FIELD_ENCRYPTION=cfg):
            self.assertEqual(set(crypto.get_keyring().aead), {"old", "new"})


# --------------------------------------------------------------------------------
@override_settings(FIELD_ENCRYPTION=config())
class FieldTests(TestCase):
    def full_customer(self):
        return make_customer(
            phone="+1 555 0100",
            address="12 Park Street\nSpringfield",
            date_of_birth=date(1990, 5, 17),
            loyalty_points=1250,
            credit_limit=Decimal("2500.50"),
            risk_score=0.37,
            is_vip=True,
            last_contacted=datetime(
                2026,
                3,
                1,
                10,
                30,
                15,
                123456,
                tzinfo=dt_tz(timedelta(hours=5, minutes=30)),
            ),
            preferences={"newsletter": True, "tags": ["a", "b"], "n": 3},
            notes="Prefers e-mail contact",
        )

    def test_every_field_type_round_trips(self):
        pk = self.full_customer().pk
        c = Customer.objects.get(pk=pk)
        self.assertEqual(c.full_name, "Alice Johnson")
        self.assertEqual(c.email, "alice@example.com")
        self.assertEqual(c.address, "12 Park Street\nSpringfield")
        self.assertEqual(c.date_of_birth, date(1990, 5, 17))
        self.assertEqual(c.loyalty_points, 1250)
        self.assertIsInstance(c.loyalty_points, int)
        self.assertEqual(c.credit_limit, Decimal("2500.50"))
        self.assertEqual(c.risk_score, 0.37)
        self.assertIs(c.is_vip, True)
        self.assertEqual(
            c.preferences, {"newsletter": True, "tags": ["a", "b"], "n": 3}
        )
        # same instant, returned in UTC
        self.assertEqual(
            c.last_contacted.isoformat(), "2026-03-01T05:00:15.123456+00:00"
        )

    def test_database_holds_only_ciphertext(self):
        row = raw_row(self.full_customer().pk)
        for column in ENCRYPTED_COLUMNS:
            self.assertTrue(row[column].startswith("enc1$a1$"), column)
        stored = " ".join(str(v) for v in row.values())
        for secret in ("Alice Johnson", "alice@example.com", "12 Park Street",
                       "Prefers e-mail", "1990-05-17", "newsletter"):  # fmt: skip
            self.assertNotIn(secret, stored)
        self.assertEqual(len(row["email_idx"]), 64)  # blind index: keyed hash only

    def test_null_and_empty_values(self):
        row = raw_row(make_customer(address="").pk)
        self.assertIsNone(row["date_of_birth"])  # NULL stays NULL
        self.assertTrue(row["address"].startswith("enc1$"))  # "" is encrypted
        c = Customer.objects.get(pk=row["id"])
        self.assertIsNone(c.date_of_birth)
        self.assertEqual(c.address, "")

    def test_equal_values_have_different_ciphertext(self):
        a, b = make_customer(email="a@example.com"), make_customer(
            email="b@example.com"
        )
        self.assertNotEqual(raw_row(a.pk)["full_name"], raw_row(b.pk)["full_name"])

    def test_queryset_apis(self):
        a = make_customer(full_name="Ann", email="ann@example.com")
        b = make_customer(full_name="Ben", email="ben@example.com")
        names = Customer.objects.order_by("pk").values_list("full_name", flat=True)
        self.assertEqual(list(names), ["Ann", "Ben"])
        self.assertEqual(
            Customer.objects.values("email").get(pk=a.pk), {"email": "ann@example.com"}
        )
        self.assertEqual(
            Customer.objects.only("full_name").get(pk=b.pk).full_name, "Ben"
        )
        self.assertEqual(
            Customer.objects.defer("notes").get(pk=b.pk).email, "ben@example.com"
        )
        a.full_name = "Anna"
        Customer.objects.bulk_update([a], ["full_name"])
        self.assertTrue(raw_row(a.pk)["full_name"].startswith("enc1$"))
        self.assertEqual(Customer.objects.get(pk=a.pk).full_name, "Anna")
        Customer.objects.filter(pk=b.pk).update(full_name="Benjamin", loyalty_points=7)
        b.refresh_from_db()
        self.assertEqual((b.full_name, b.loyalty_points), ("Benjamin", 7))
        self.assertTrue(raw_row(b.pk)["loyalty_points"].startswith("enc1$"))

    def test_bulk_create_encrypts_and_indexes(self):
        Customer.objects.bulk_create([Customer(full_name="Cy", email="cy@example.com")])
        found = Customer.objects.get(email_idx="cy@example.com")
        self.assertTrue(raw_row(found.pk)["email"].startswith("enc1$"))

    def test_filtering_encrypted_fields_is_blocked(self):
        make_customer()
        blocked = (
            {"full_name": "Alice Johnson"},
            {"full_name__icontains": "alice"},
            {"loyalty_points__gt": 1},
            {"date_of_birth__year": 1990},
        )
        for lookup in blocked:
            with self.assertRaises(FieldError, msg=str(lookup)):
                Customer.objects.filter(**lookup)
        with self.assertRaises(FieldError):
            Customer.objects.exclude(full_name="x")
        self.assertEqual(Customer.objects.filter(date_of_birth__isnull=True).count(), 1)
        self.assertEqual(Customer.objects.filter(date_of_birth=None).count(), 1)

    def test_serializers_expose_plaintext(self):
        # Documented behaviour: dumpdata / serializers output DECRYPTED values.
        data = serializers.serialize("json", [make_customer()])
        self.assertIn("alice@example.com", data)

    @isolate_apps("customers")
    def test_system_checks_reject_unique_and_index(self):
        class Bad(models.Model):
            a = EncryptedCharField(max_length=10, unique=True)
            b = EncryptedCharField(max_length=10, db_index=True)

            class Meta:
                app_label = "customers"

        self.assertEqual(
            sorted(e.id for e in Bad.check()),
            ["secure_fields.E001", "secure_fields.E003"],
        )

    @isolate_apps("customers")
    def test_system_checks_for_blind_index(self):
        class Bad(models.Model):
            secret = EncryptedCharField(max_length=10)
            idx = BlindIndexField(source="secret")
            idx2 = BlindIndexField(source="missing")

            class Meta:
                app_label = "customers"

        ids = sorted(e.id for e in Bad.check())
        self.assertEqual(
            ids, ["secure_fields.E010", "secure_fields.E011", "secure_fields.E011"]
        )

    @isolate_apps("customers")
    def test_ordering_on_an_encrypted_field_is_flagged(self):
        class Sorted(models.Model):
            a = EncryptedCharField(max_length=10)

            class Meta:
                app_label = "customers"
                ordering = ["-a"]

        self.assertEqual([w.id for w in Sorted.check()], ["secure_fields.W004"])

    def test_dumpdata_and_loaddata_round_trip(self):
        make_customer(phone="+1 555 0100")
        out = StringIO()
        call_command("dumpdata", "customers", stdout=out)
        dumped = out.getvalue()
        self.assertIn("alice@example.com", dumped)  # fixtures contain PLAINTEXT
        Customer.objects.all().delete()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write(dumped)
        call_command("loaddata", handle.name, verbosity=0)
        customer = Customer.objects.get()
        self.assertTrue(
            raw_row(customer.pk)["email"].startswith("enc1$")
        )  # re-encrypted
        self.assertEqual(customer.email, "alice@example.com")
        self.assertTrue(Customer.objects.filter(email_idx="alice@example.com").exists())

    def test_loaddata_without_indexes_needs_a_rebuild(self):
        make_customer()
        out = StringIO()
        call_command("dumpdata", "customers", stdout=out)
        records = json.loads(out.getvalue())
        for record in records:  # a hand-written fixture would not contain the digests
            record["fields"].pop("email_idx")
            record["fields"].pop("phone_idx")
        Customer.objects.all().delete()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(records, handle)
        call_command("loaddata", handle.name, verbosity=0)
        self.assertFalse(
            Customer.objects.filter(email_idx="alice@example.com").exists()
        )
        call_command("reencrypt_fields", "--rebuild-blind-index", stdout=StringIO())
        self.assertTrue(Customer.objects.filter(email_idx="alice@example.com").exists())

    def test_configuration_check(self):
        with override_settings(FIELD_ENCRYPTION={"KEYS": "", "ACTIVE_KEY_ID": ""}):
            self.assertEqual(
                [e.id for e in check_field_encryption_settings(None)],
                ["secure_fields.E100"],
            )
        with override_settings(FIELD_ENCRYPTION=config(fallback=True)):
            self.assertEqual(
                [e.id for e in check_field_encryption_settings(None)],
                ["secure_fields.W102"],
            )
        self.assertEqual(check_field_encryption_settings(None), [])

    def test_migrations_are_up_to_date(self):
        out = StringIO()
        call_command("makemigrations", "customers", "--check", "--dry-run", stdout=out)
        self.assertIn("No changes detected", out.getvalue())


# --------------------------------------------------------------------------------
@override_settings(FIELD_ENCRYPTION=config())
class BlindIndexTests(TestCase):
    def setUp(self):
        self.alice = make_customer(email="Alice@Example.com", phone="+91 98765-43210")
        self.bob = make_customer(full_name="Bob", email="bob@example.com", phone="")

    def test_exact_lookup_applies_the_normalizer(self):
        self.assertEqual(
            Customer.objects.get(email_idx="  ALICE@example.COM ").pk, self.alice.pk
        )

    def test_iexact_and_in_lookups(self):
        self.assertEqual(
            list(Customer.objects.filter(email_idx__iexact="BOB@example.com")),
            [self.bob],
        )
        found = Customer.objects.filter(
            email_idx__in=["alice@example.com", "x@example.com"]
        )
        self.assertEqual([c.pk for c in found], [self.alice.pk])

    def test_digits_normalizer(self):
        self.assertEqual(
            Customer.objects.get(phone_idx="9198765 43210").pk, self.alice.pk
        )

    def test_blank_values_get_no_index(self):
        self.assertIsNone(raw_row(self.bob.pk)["phone_idx"])
        self.assertEqual(list(Customer.objects.filter(phone_idx=None)), [self.bob])

    def test_text_that_normalises_to_nothing_matches_no_row(self):
        # "digits" removes every letter, so this search term becomes empty. It must
        # not be treated as IS NULL (which would match every row without a phone).
        self.assertFalse(Customer.objects.filter(phone_idx="no digits here").exists())
        self.assertFalse(Customer.objects.filter(phone_idx__in=["abc", "---"]).exists())

    def test_unknown_value_finds_nothing(self):
        self.assertFalse(
            Customer.objects.filter(email_idx="nobody@example.com").exists()
        )

    def test_unique_index_blocks_duplicates(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_customer(email="ALICE@example.com")

    def test_full_clean_reports_duplicates_on_the_source_field(self):
        duplicate = Customer(full_name="Dup", email="alice@EXAMPLE.com")
        with self.assertRaises(ValidationError) as ctx:
            duplicate.full_clean()
        self.assertEqual(list(ctx.exception.message_dict), ["email"])
        self.alice.full_clean()  # an existing row does not clash with itself

    def test_index_follows_save(self):
        self.alice.email = "alice.new@example.com"
        self.alice.save()
        self.assertFalse(
            Customer.objects.filter(email_idx="alice@example.com").exists()
        )
        self.assertTrue(
            Customer.objects.filter(email_idx="alice.new@example.com").exists()
        )

    def test_index_follows_save_with_update_fields(self):
        self.alice.email = "x@example.com"
        self.alice.save(update_fields=["email"])
        self.assertTrue(Customer.objects.filter(email_idx="x@example.com").exists())

    def test_queryset_update_needs_the_index_set_explicitly(self):
        Customer.objects.filter(pk=self.alice.pk).update(email="changed@example.com")
        self.assertFalse(
            Customer.objects.filter(email_idx="changed@example.com").exists()
        )
        index = Customer._meta.get_field("email_idx")
        Customer.objects.filter(pk=self.alice.pk).update(
            email="changed@example.com", email_idx=index.compute("changed@example.com")
        )
        self.assertTrue(
            Customer.objects.filter(email_idx="changed@example.com").exists()
        )


# --------------------------------------------------------------------------------
class KeyRotationTests(TestCase):
    def setUp(self):
        self.k1, self.k2, self.blind = (crypto.generate_key() for _ in range(3))

    def cfg(self, keys, active, blind=None):
        return config(keys=keys, active=active, blind=blind or self.blind)

    @staticmethod
    def status_line(text, field):
        return next(
            l for l in text.splitlines() if l.startswith(f"customers.Customer.{field}:")
        )

    def test_full_rotation_workflow(self):
        with override_settings(FIELD_ENCRYPTION=self.cfg({"k1": self.k1}, "k1")):
            a = make_customer(email="a@example.com")
            b = make_customer(full_name="B", email="b@example.com")
            self.assertTrue(raw_row(a.pk)["email"].startswith("enc1$k1$"))

        both = self.cfg({"k1": self.k1, "k2": self.k2}, "k2")
        with override_settings(FIELD_ENCRYPTION=both):
            self.assertEqual(Customer.objects.get(pk=a.pk).email, "a@example.com")
            new = make_customer(full_name="C", email="c@example.com")
            self.assertTrue(raw_row(new.pk)["email"].startswith("enc1$k2$"))

            out = StringIO()
            call_command("encryption_status", stdout=out)
            line = self.status_line(out.getvalue(), "email")
            self.assertIn("k1=2", line)
            self.assertIn("k2=1", line)
            self.assertIn("pending=2", line)
            with self.assertRaises(CommandError):
                call_command("encryption_status", "--check", stdout=StringIO())

            before = raw_row(a.pk)["email"]
            call_command("reencrypt_fields", "--dry-run", stdout=out)
            self.assertEqual(raw_row(a.pk)["email"], before)  # dry run changes nothing

            call_command("reencrypt_fields", stdout=out)
            self.assertTrue(raw_row(a.pk)["email"].startswith("enc1$k2$"))
            self.assertTrue(raw_row(b.pk)["notes"].startswith("enc1$k2$"))
            call_command("encryption_status", "--check", stdout=StringIO())

        with override_settings(FIELD_ENCRYPTION=self.cfg({"k2": self.k2}, "k2")):
            self.assertEqual(Customer.objects.get(pk=b.pk).email, "b@example.com")
            self.assertEqual(Customer.objects.get(email_idx="a@example.com").pk, a.pk)

    def test_removing_a_key_too_early_fails_loudly(self):
        with override_settings(FIELD_ENCRYPTION=self.cfg({"k1": self.k1}, "k1")):
            pk = make_customer().pk
        with override_settings(FIELD_ENCRYPTION=self.cfg({"k2": self.k2}, "k2")):
            with self.assertRaisesMessage(crypto.DecryptionError, "not configured"):
                Customer.objects.get(pk=pk)

    def test_rebuild_blind_index_after_changing_the_blind_key(self):
        keys = {"k1": self.k1}
        with override_settings(FIELD_ENCRYPTION=self.cfg(keys, "k1")):
            make_customer(email="a@example.com")
        with override_settings(
            FIELD_ENCRYPTION=self.cfg(keys, "k1", blind=crypto.generate_key())
        ):
            self.assertFalse(
                Customer.objects.filter(email_idx="a@example.com").exists()
            )
            call_command("reencrypt_fields", "--rebuild-blind-index", stdout=StringIO())
            self.assertTrue(Customer.objects.filter(email_idx="a@example.com").exists())


# --------------------------------------------------------------------------------
class LegacyDataTests(TestCase):
    CFG = config()

    def insert_plain_row(self, email="lee@example.com"):
        """Insert a row the way an un-encrypted application would have stored it."""
        columns = list(ENCRYPTED_COLUMNS) + ["email_idx", "phone_idx", "created_at"]
        values = [
            "Legacy Lee", "lee@example.com", "5550101", "1 Old Road", "1985-02-03", "42",
            "100.25", "0.5", "1", "2024-01-02 03:04:05", '{"vip": true}', "old note",
            None, None, "2024-01-01 00:00:00",
        ]  # fmt: skip
        marks = ", ".join(["%s"] * len(columns))
        with connection.cursor() as cursor:
            cursor.execute(
                f"INSERT INTO customers_customer ({', '.join(columns)}) VALUES ({marks})",
                values,
            )
            return cursor.lastrowid

    @override_settings(FIELD_ENCRYPTION=CFG)
    def test_plaintext_is_rejected_by_default(self):
        pk = self.insert_plain_row()
        with self.assertRaises(crypto.DecryptionError):
            Customer.objects.get(pk=pk)

    @override_settings(FIELD_ENCRYPTION=CFG)
    def test_duplicates_are_reported_during_migration(self):
        self.insert_plain_row("lee@example.com")
        self.insert_plain_row("LEE@example.com")  # same value once normalised
        with self.assertRaisesMessage(CommandError, "share the same value"):
            call_command("reencrypt_fields", stdout=StringIO())

    @override_settings(FIELD_ENCRYPTION=CFG)
    def test_migration_procedure(self):
        pk = self.insert_plain_row()
        with override_settings(
            FIELD_ENCRYPTION=dict(self.CFG, ALLOW_PLAINTEXT_FALLBACK=True)
        ):
            legacy = Customer.objects.get(pk=pk)
            self.assertEqual(legacy.full_name, "Legacy Lee")
            self.assertEqual(legacy.loyalty_points, 42)
            self.assertEqual(legacy.date_of_birth, date(1985, 2, 3))
            self.assertEqual(legacy.credit_limit, Decimal("100.25"))
            self.assertIs(legacy.is_vip, True)
            self.assertEqual(legacy.preferences, {"vip": True})
            self.assertEqual(
                legacy.last_contacted, datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt_tz.utc)
            )

        out = StringIO()
        call_command("encryption_status", stdout=out)  # works without fallback
        self.assertIn("plaintext=1", out.getvalue())

        call_command("reencrypt_fields", stdout=out)  # also works without fallback
        row = raw_row(pk)
        for column in ENCRYPTED_COLUMNS:
            self.assertTrue(row[column].startswith("enc1$a1$"), column)
        self.assertEqual(len(row["email_idx"]), 64)

        fresh = Customer.objects.get(
            email_idx="LEE@example.com"
        )  # fallback is off again
        self.assertEqual((fresh.email, fresh.loyalty_points), ("lee@example.com", 42))
        call_command("encryption_status", "--check", stdout=StringIO())


# --------------------------------------------------------------------------------
@override_settings(FIELD_ENCRYPTION=config())
class CommandAndAdminTests(TestCase):
    def test_generate_encryption_key(self):
        out = StringIO()
        call_command("generate_encryption_key", "--count", "2", stdout=out)
        keys = out.getvalue().split()
        self.assertEqual(len(keys), 2)
        self.assertTrue(all(len(base64.urlsafe_b64decode(k)) == 32 for k in keys))

    def test_unknown_model_is_reported(self):
        with self.assertRaises(CommandError):
            call_command("reencrypt_fields", "--model", "nope.Nope", stdout=StringIO())

    def test_admin_search_uses_the_blind_index(self):
        make_customer(phone="+1 555 0100")
        make_customer(full_name="Bob", email="bob@example.com")
        model_admin = admin.site._registry[Customer]
        request = RequestFactory().get("/admin/customers/customer/")
        for term in ("ALICE@example.com", "15550100"):
            found, _ = model_admin.get_search_results(
                request, Customer.objects.all(), term
            )
            self.assertEqual([c.full_name for c in found], ["Alice Johnson"], term)

    def test_admin_pages_add_edit_search_and_duplicate_validation(self):
        User.objects.create_superuser("root", "root@example.com", "pw")
        self.client.login(username="root", password="pw")
        form = {
            "full_name": "Zed Zed",
            "email": "zed@example.com",
            "phone": "",
            "address": "",
            "date_of_birth": "",
            "loyalty_points": "3",
            "credit_limit": "",
            "risk_score": "",
            "last_contacted_0": "",
            "last_contacted_1": "",
            "preferences": "{}",
            "notes": "",
            "_save": "Save",
        }
        add_url = "/admin/customers/customer/add/"
        self.assertEqual(self.client.post(add_url, form).status_code, 302)
        customer = Customer.objects.get(email_idx="zed@example.com")
        self.assertEqual(customer.full_name, "Zed Zed")
        self.assertTrue(raw_row(customer.pk)["full_name"].startswith("enc1$"))

        # the admin log stores str(obj): it must never contain personal data
        self.assertEqual(LogEntry.objects.get().object_repr, f"Customer #{customer.pk}")
        self.assertEqual(
            admin.site._registry[Customer].sortable_by, ("id", "created_at")
        )
        self.assertContains(
            self.client.get(f"/admin/customers/customer/{customer.pk}/change/"),
            "Zed Zed",
        )
        self.assertContains(
            self.client.get("/admin/customers/customer/?q=ZED@example.com"), "Zed Zed"
        )

        duplicate = self.client.post(add_url, dict(form, email="ZED@example.com"))
        self.assertEqual(duplicate.status_code, 200)  # form re-displayed, not a crash
        self.assertContains(duplicate, "Email already exists.")
        self.assertEqual(Customer.objects.count(), 1)
