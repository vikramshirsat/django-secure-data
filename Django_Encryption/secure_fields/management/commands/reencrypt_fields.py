from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction
from django.db.models import F, TextField
from django.db.models.functions import Cast

from secure_fields import crypto
from secure_fields.fields import iter_encrypted_fields


class Command(BaseCommand):
    help = (
        "Encrypt legacy plaintext values and re-encrypt values stored under an old "
        "key, so that every value uses the active key. Safe to run repeatedly."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--model",
            action="append",
            dest="models",
            metavar="app_label.Model",
            help="Only process this model (may be repeated).",
        )
        parser.add_argument("--batch-size", type=int, default=500)
        parser.add_argument("--dry-run", action="store_true", help="Count only.")
        parser.add_argument(
            "--rebuild-blind-index",
            action="store_true",
            help="Recompute blind indexes for every row (after changing the key).",
        )

    def handle(self, *args, **options):
        active = crypto.get_keyring().active_key_id
        labels = options["models"] or [None]
        targets = []
        for label in labels:
            found = list(iter_encrypted_fields(label))
            if label and not found:
                raise CommandError(f"No encrypted fields found for '{label}'.")
            targets.extend(found)
        if not targets:
            self.stdout.write("No models use encrypted fields.")
            return
        with crypto.allow_plaintext_fallback():  # lets us read legacy plain values
            for model, fields, indexes in targets:
                examined, changed = self.process(
                    model, fields, indexes, active, options
                )
                verb = "would update" if options["dry_run"] else "updated"
                self.stdout.write(
                    f"{model._meta.label}: examined {examined}, {verb} {changed}"
                )

    @staticmethod
    def needs_update(raw, active):
        if raw is None:
            return False
        return not crypto.is_encrypted(raw) or crypto.stored_key_id(raw) != active

    def process(self, model, fields, indexes, active, options):
        manager = model._base_manager
        raw_columns = {
            f"_raw_{f.name}": Cast(F(f.name), output_field=TextField()) for f in fields
        }
        queryset = manager.annotate(**raw_columns).order_by("pk")
        queryset = queryset.values_list("pk", *raw_columns)
        last_pk, examined, changed = None, 0, 0
        while True:
            page = queryset if last_pk is None else queryset.filter(pk__gt=last_pk)
            rows = list(page[: options["batch_size"]])
            if not rows:
                break
            last_pk = rows[-1][0]
            examined += len(rows)
            pending = [
                row[0]
                for row in rows
                if options["rebuild_blind_index"]
                or any(self.needs_update(raw, active) for raw in row[1:])
            ]
            changed += len(pending)
            if pending and not options["dry_run"]:
                self.rewrite(model, fields, indexes, pending)
        return examined, changed

    def rewrite(self, model, fields, indexes, pks):
        manager = model._base_manager
        with transaction.atomic():
            for obj in manager.filter(pk__in=pks):
                try:
                    values = {f.name: getattr(obj, f.name) for f in fields}
                except crypto.DecryptionError as exc:
                    raise CommandError(
                        f"{model._meta.label} pk={obj.pk}: {exc}"
                    ) from exc
                for index in indexes:
                    values[index.name] = index.compute(getattr(obj, index.source))
                try:
                    with transaction.atomic():
                        manager.filter(pk=obj.pk).update(**values)
                except IntegrityError as exc:
                    raise CommandError(
                        f"{model._meta.label} pk={obj.pk}: two rows share the same "
                        "value once normalised (for example e-mail addresses that "
                        "differ only in letter case). Fix the duplicate data and "
                        f"run the command again. Database message: {exc}"
                    ) from exc
