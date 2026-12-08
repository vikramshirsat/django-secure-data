from django.core.management.base import BaseCommand, CommandError
from django.db.models import Count, F, Q, TextField
from django.db.models.functions import Cast

from secure_fields import crypto
from secure_fields.fields import iter_encrypted_fields


class Command(BaseCommand):
    help = "Show how stored values are protected and what still needs re-encryption."

    def add_arguments(self, parser):
        parser.add_argument(
            "--check",
            action="store_true",
            help="Exit with an error if any value is not encrypted with the active key.",
        )

    def handle(self, *args, **options):
        keyring = crypto.get_keyring()
        key_ids = list(keyring.aead)
        pending_total = 0
        self.stdout.write(f"Active key: {keyring.active_key_id}")
        for model, fields, _ in iter_encrypted_fields():
            for field in fields:
                raw = model._base_manager.annotate(
                    _raw=Cast(F(field.name), output_field=TextField())
                )
                counts = {
                    "total": Count("pk"),
                    "nulls": Count("pk", filter=Q(_raw__isnull=True)),
                    "encrypted": Count(
                        "pk",
                        filter=Q(_raw__startswith=crypto.PREFIX + crypto.SEPARATOR),
                    ),
                }
                for i, key_id in enumerate(key_ids):
                    prefix = (
                        f"{crypto.PREFIX}{crypto.SEPARATOR}{key_id}{crypto.SEPARATOR}"
                    )
                    counts[f"k{i}"] = Count("pk", filter=Q(_raw__startswith=prefix))
                result = raw.aggregate(**counts)
                by_key = {k: result[f"k{i}"] for i, k in enumerate(key_ids)}
                legacy = result["total"] - result["nulls"] - result["encrypted"]
                unknown = result["encrypted"] - sum(by_key.values())
                stale = sum(n for k, n in by_key.items() if k != keyring.active_key_id)
                pending = legacy + unknown + stale
                pending_total += pending
                keys_text = " ".join(f"{k}={n}" for k, n in by_key.items())
                self.stdout.write(
                    f"{model._meta.label}.{field.name}: rows={result['total']} "
                    f"null={result['nulls']} {keys_text} plaintext={legacy} "
                    f"unknown-key={unknown} -> pending={pending}"
                )
        if pending_total:
            self.stdout.write(
                self.style.WARNING(
                    f"{pending_total} value(s) need re-encryption: "
                    "run 'python manage.py reencrypt_fields'."
                )
            )
            if options["check"]:
                raise CommandError("Some values are not encrypted with the active key.")
        else:
            self.stdout.write(
                self.style.SUCCESS("All stored values use the active key.")
            )
