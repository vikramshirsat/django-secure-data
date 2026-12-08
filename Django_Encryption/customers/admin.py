from django.contrib import admin

from .models import Customer


@admin.register(Customer)
class CustomerAdmin(admin.ModelAdmin):
    list_display = ("id", "full_name", "email", "phone", "created_at")
    # '=' means exact match; the typed value is hashed and compared with the index.
    search_fields = ("=email_idx", "=phone_idx")
    sortable_by = ("id", "created_at")  # ciphertext cannot be sorted meaningfully
    readonly_fields = ("created_at",)
