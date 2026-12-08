"""Encrypted model fields, blind indexes, and the model mixin that maintains them."""

import json
import re
from datetime import timezone as dt_timezone

from django.apps import apps
from django.conf import settings
from django.core import checks
from django.core.exceptions import FieldDoesNotExist, FieldError, ValidationError
from django.db import models
from django.db.models.lookups import Exact, In
from django.utils import timezone

from . import crypto


class EncryptedExact(Exact):
    """On an encrypted field only `field=None` (IS NULL) is allowed."""

    def __init__(self, lhs, rhs):
        if rhs is not None:
            raise FieldError(
                f"Cannot filter on encrypted field '{lhs.output_field.name}': every "
                "value is stored with a random nonce. Use a BlindIndexField for "
                "exact-match lookups."
            )
        super().__init__(lhs, rhs)


class EncryptedFieldMixin:
    """Store the value of a standard Django field as ciphertext in a TEXT column.

    The Python value is converted to text, encrypted with AES-256-GCM and saved as
    'enc1$<key_id>$<token>'. On read it is decrypted and converted back, so views,
    forms, templates and the admin keep working with ordinary Python values.
    """

    def __init__(self, *args, context=None, **kwargs):
        self._explicit_context = context
        self.context = context
        super().__init__(*args, **kwargs)

    # -- identity / migrations ------------------------------------------------
    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        if self._explicit_context is not None:
            kwargs["context"] = self._explicit_context
        return name, path, args, kwargs

    def contribute_to_class(self, cls, name, private_only=False):
        super().contribute_to_class(cls, name, private_only=private_only)
        if self._explicit_context is None:
            # Bind ciphertext to "app.model.field" (authenticated, not secret).
            self.context = f"{cls._meta.label_lower}.{name}"

    def get_internal_type(self):
        return "TextField"  # ciphertext is always stored in a TEXT column

    # -- value conversion -----------------------------------------------------
    def to_text(self, value):
        """Python value -> text that will be encrypted."""
        return str(value)

    def from_text(self, text):
        """Decrypted text -> Python value."""
        return self.to_python(text)

    def get_db_prep_value(self, value, connection, prepared=False):
        if value is None:
            return None
        if not prepared:
            value = self.get_prep_value(value)
            if value is None:
                return None
        return crypto.encrypt_text(self.to_text(value), self.context)

    def get_db_prep_save(self, value, connection):
        # Some Django versions (e.g. DecimalField in 4.2) override this method and
        # would bypass get_db_prep_value(). Always go through the encryption path.
        if hasattr(value, "as_sql"):
            return value  # database expressions cannot be encrypted
        return self.get_db_prep_value(value, connection, prepared=False)

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        return self.from_text(crypto.decrypt_text(value, self.context))

    # -- unsupported database operations --------------------------------------
    def get_lookup(self, lookup_name):
        if lookup_name == "isnull":
            return super().get_lookup(lookup_name)
        if lookup_name == "exact":
            return EncryptedExact
        raise FieldError(
            f"Lookup '{lookup_name}' is not supported on encrypted field "
            f"'{self.name}'. Use a BlindIndexField for exact-match lookups or "
            "filter in Python after loading the rows."
        )

    def get_transform(self, lookup_name):
        return None

    def check(self, **kwargs):
        errors = super().check(**kwargs)
        if self.primary_key:
            errors.append(
                checks.Error(
                    "Encrypted fields cannot be primary keys.",
                    obj=self,
                    id="secure_fields.E002",
                )
            )
        elif self.unique:
            errors.append(
                checks.Error(
                    "Encrypted fields cannot use unique=True (ciphertext is random).",
                    hint="Add BlindIndexField(source=..., unique=True) instead.",
                    obj=self,
                    id="secure_fields.E001",
                )
            )
        ordering = {
            o.lstrip("-+") for o in self.model._meta.ordering if isinstance(o, str)
        }
        if self.name in ordering:
            errors.append(
                checks.Warning(
                    "Meta.ordering uses an encrypted field: rows would be sorted by "
                    "random ciphertext, not by the real value.",
                    hint="Order by a plain field, or sort in Python after loading.",
                    obj=self,
                    id="secure_fields.W004",
                )
            )
        if self.db_index:
            errors.append(
                checks.Error(
                    "Encrypted fields cannot use db_index=True (ciphertext is random).",
                    hint="Index a BlindIndexField instead.",
                    obj=self,
                    id="secure_fields.E003",
                )
            )
        return errors


class EncryptedCharField(EncryptedFieldMixin, models.CharField):
    pass


class EncryptedTextField(EncryptedFieldMixin, models.TextField):
    pass


class EncryptedEmailField(EncryptedFieldMixin, models.EmailField):
    pass


class EncryptedIntegerField(EncryptedFieldMixin, models.IntegerField):
    pass


class EncryptedFloatField(EncryptedFieldMixin, models.FloatField):
    pass


class EncryptedDecimalField(EncryptedFieldMixin, models.DecimalField):
    pass


class EncryptedBooleanField(EncryptedFieldMixin, models.BooleanField):
    pass


class EncryptedDateField(EncryptedFieldMixin, models.DateField):
    pass


class EncryptedDateTimeField(EncryptedFieldMixin, models.DateTimeField):
    def to_text(self, value):
        if timezone.is_aware(value):
            value = value.astimezone(dt_timezone.utc)
        return value.isoformat()

    def from_text(self, text):
        value = super().from_text(text)
        if value is not None and settings.USE_TZ and timezone.is_naive(value):
            # un-encrypted legacy values were stored as naive UTC by Django
            value = timezone.make_aware(value, dt_timezone.utc)
        return value


class EncryptedJSONField(EncryptedFieldMixin, models.JSONField):
    def get_prep_value(self, value):
        return value  # serialisation is done in to_text()

    def to_text(self, value):
        return json.dumps(value, cls=self.encoder, separators=(",", ":"))

    def from_text(self, text):
        return json.loads(text, cls=self.decoder)

    def _check_supported(self, databases):
        return []  # stored as text, so the database needs no JSON support


# --------------------------------------------------------------------------------
# Blind index: deterministic keyed hash stored beside the encrypted column
# --------------------------------------------------------------------------------
NORMALIZERS = {
    "exact": lambda text: text,
    "lower": lambda text: text.strip().casefold(),
    "digits": lambda text: re.sub(r"\D", "", text),
}


class BlindIndexExact(Exact):
    """filter(index_field='plain value') -> the value is hashed before comparing."""

    def get_prep_lookup(self):
        if self.rhs is None or hasattr(self.rhs, "resolve_expression"):
            return self.rhs
        return self.lhs.output_field.lookup_value(self.rhs)


class BlindIndexIExact(BlindIndexExact):
    lookup_name = "iexact"  # lets the admin's '=field' search syntax work


class BlindIndexIn(In):
    def get_prep_lookup(self):
        if hasattr(self.rhs, "resolve_expression"):
            return self.rhs
        field = self.lhs.output_field
        return [
            v if hasattr(v, "resolve_expression") else field.lookup_value(v)
            for v in self.rhs
        ]


class BlindIndexField(models.CharField):
    """HMAC-SHA256 of another field, enabling exact-match search and uniqueness.

    The digest is recomputed automatically on save(). Use it only for fields that
    have many distinct values: equal values produce equal digests.
    """

    def __init__(self, source, normalize="exact", context=None, **kwargs):
        if normalize not in NORMALIZERS:
            raise ValueError(f"normalize must be one of {sorted(NORMALIZERS)}")
        self.source = source
        self.normalize = normalize
        self._explicit_context = context
        self.context = context
        kwargs.setdefault("max_length", 64)
        kwargs.setdefault("null", True)
        kwargs.setdefault("blank", True)
        kwargs.setdefault("editable", False)
        kwargs.setdefault("db_index", True)
        super().__init__(**kwargs)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        kwargs["source"] = self.source
        kwargs["normalize"] = self.normalize
        if self._explicit_context is not None:
            kwargs["context"] = self._explicit_context
        return name, path, args, kwargs

    def contribute_to_class(self, cls, name, private_only=False):
        super().contribute_to_class(cls, name, private_only=private_only)
        if self._explicit_context is None:
            self.context = f"{cls._meta.label_lower}.{self.source}"

    def compute(self, value):
        """Return the digest for a plain value (None for None or empty values)."""
        if value is None:
            return None
        text = NORMALIZERS[self.normalize](str(value))
        if text == "":
            return None
        return crypto.blind_index(text, self.context)

    def lookup_value(self, value):
        """Digest used by lookups. Text that normalises to nothing matches no row."""
        if value is None:
            return None
        digest = self.compute(value)
        return "" if digest is None else digest

    def pre_save(self, model_instance, add):
        digest = self.compute(getattr(model_instance, self.source))
        setattr(model_instance, self.attname, digest)
        return digest

    def check(self, **kwargs):
        errors = super().check(**kwargs)
        try:
            source = self.model._meta.get_field(self.source)
        except FieldDoesNotExist:
            errors.append(
                checks.Error(
                    f"BlindIndexField source '{self.source}' does not exist on "
                    f"{self.model._meta.label}.",
                    obj=self,
                    id="secure_fields.E010",
                )
            )
        else:
            if not isinstance(source, EncryptedFieldMixin):
                errors.append(
                    checks.Warning(
                        f"'{self.source}' is not an encrypted field; a blind index "
                        "is only useful for encrypted data.",
                        obj=self,
                        id="secure_fields.W012",
                    )
                )
        if not issubclass(self.model, BlindIndexModelMixin):
            errors.append(
                checks.Error(
                    "Models with a BlindIndexField must inherit BlindIndexModelMixin "
                    "(as the first base class).",
                    obj=self,
                    id="secure_fields.E011",
                )
            )
        return errors


BlindIndexField.register_lookup(BlindIndexExact)
BlindIndexField.register_lookup(BlindIndexIExact)
BlindIndexField.register_lookup(BlindIndexIn)


class BlindIndexModelMixin:
    """Keeps blind indexes correct for save(update_fields=...) and unique checks."""

    def save(self, *args, **kwargs):
        update_fields = kwargs.get("update_fields")
        if update_fields is not None:
            wanted = set(update_fields)
            for field in self._meta.concrete_fields:
                if isinstance(field, BlindIndexField) and field.source in wanted:
                    wanted.add(field.name)
            kwargs["update_fields"] = wanted
        super().save(*args, **kwargs)

    def validate_unique(self, exclude=None):
        errors = {}
        try:
            super().validate_unique(exclude=exclude)
        except ValidationError as exc:
            errors = exc.update_error_dict(errors)
        for field in self._meta.concrete_fields:
            if not (isinstance(field, BlindIndexField) and field.unique):
                continue
            if exclude and field.source in exclude:
                continue
            value = getattr(self, field.source)
            if field.compute(value) is None:
                continue
            others = type(self)._default_manager.filter(**{field.name: value})
            if self.pk is not None:
                others = others.exclude(pk=self.pk)
            if others.exists():
                source = self._meta.get_field(field.source)
                message = ValidationError(
                    f"{source.verbose_name.capitalize()} already exists.",
                    code="unique",
                )
                errors.setdefault(field.source, []).append(message)
        if errors:
            raise ValidationError(errors)


def iter_encrypted_fields(model_label=None):
    """Yield (model, encrypted_fields, blind_index_fields) for each model using them."""
    for model in apps.get_models():
        if model._meta.proxy:
            continue
        if model_label and model._meta.label_lower != model_label.lower():
            continue
        fields = model._meta.local_concrete_fields
        encrypted = [f for f in fields if isinstance(f, EncryptedFieldMixin)]
        if encrypted:
            indexes = [f for f in fields if isinstance(f, BlindIndexField)]
            yield model, encrypted, indexes
