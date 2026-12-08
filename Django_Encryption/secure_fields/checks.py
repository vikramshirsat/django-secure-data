from django.apps import apps
from django.core import checks
from django.core.exceptions import ImproperlyConfigured

from . import crypto


@checks.register()
def check_field_encryption_settings(app_configs, **kwargs):
    """Fail fast (at startup, migrate, check) when the key configuration is wrong."""
    from .fields import BlindIndexField, EncryptedFieldMixin

    uses_encryption = uses_blind_index = False
    for model in apps.get_models():
        for field in model._meta.local_fields:
            uses_encryption |= isinstance(field, EncryptedFieldMixin)
            uses_blind_index |= isinstance(field, BlindIndexField)
    if not (uses_encryption or uses_blind_index):
        return []
    try:
        keyring = crypto.get_keyring()
    except ImproperlyConfigured as exc:
        return [
            checks.Error(
                str(exc),
                hint="Set the FIELD_ENCRYPTION_* environment variables.",
                id="secure_fields.E100",
            )
        ]
    problems = []
    if uses_blind_index and keyring.blind_index_key is None:
        problems.append(
            checks.Error(
                "BlindIndexField is used but FIELD_ENCRYPTION['BLIND_INDEX_KEY'] "
                "is not set.",
                id="secure_fields.E101",
            )
        )
    if keyring.allow_plaintext_fallback:
        problems.append(
            checks.Warning(
                "ALLOW_PLAINTEXT_FALLBACK is enabled: un-encrypted stored values "
                "are accepted. Disable it as soon as the data migration is done.",
                id="secure_fields.W102",
            )
        )
    return problems
