from django.apps import AppConfig


class SecureFieldsConfig(AppConfig):
    name = "secure_fields"
    verbose_name = "Secure fields"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        from django.test.signals import setting_changed

        from . import checks  # noqa: F401  (registers the system checks)
        from .crypto import get_keyring

        def reset_keyring(*, setting, **kwargs):
            if setting == "FIELD_ENCRYPTION":
                get_keyring.cache_clear()

        setting_changed.connect(
            reset_keyring, weak=False, dispatch_uid="secure_fields.reset_keyring"
        )
