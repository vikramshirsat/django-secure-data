from django.db import models

from secure_fields.fields import (
    BlindIndexField,
    BlindIndexModelMixin,
    EncryptedBooleanField,
    EncryptedCharField,
    EncryptedDateField,
    EncryptedDateTimeField,
    EncryptedDecimalField,
    EncryptedEmailField,
    EncryptedFloatField,
    EncryptedIntegerField,
    EncryptedJSONField,
    EncryptedTextField,
)


class Customer(BlindIndexModelMixin, models.Model):
    # --- sensitive data: stored encrypted -------------------------------------
    full_name = EncryptedCharField(max_length=150)
    email = EncryptedEmailField()
    phone = EncryptedCharField(max_length=20, blank=True)
    address = EncryptedTextField(blank=True)
    date_of_birth = EncryptedDateField(null=True, blank=True)
    loyalty_points = EncryptedIntegerField(default=0)
    credit_limit = EncryptedDecimalField(
        max_digits=10, decimal_places=2, null=True, blank=True
    )
    risk_score = EncryptedFloatField(null=True, blank=True)
    is_vip = EncryptedBooleanField(default=False)
    last_contacted = EncryptedDateTimeField(null=True, blank=True)
    preferences = EncryptedJSONField(default=dict, blank=True)
    notes = EncryptedTextField(blank=True)

    # --- blind indexes: exact-match search + uniqueness -----------------------
    email_idx = BlindIndexField(source="email", normalize="lower", unique=True)
    phone_idx = BlindIndexField(source="phone", normalize="digits")

    # --- non-sensitive data: stays plain so it can be filtered and sorted -----
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Customer #{self.pk}"
