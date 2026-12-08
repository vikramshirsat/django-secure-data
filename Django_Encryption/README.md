# Django field-level encryption: reference implementation

Companion code for the Word guide "Django Field-Level Encryption: Technical Implementation Guide".

## Run the automated tests (53)

    pip install -r requirements.txt
    python manage.py test customers --settings=config.test_settings

Tested on Django 4.2.30, 5.2.20 and 6.1.4 (Python 3.12, SQLite 3.45).

## Use it in your own project

1. Copy the `secure_fields/` folder into your project and add `"secure_fields"` to `INSTALLED_APPS`.
2. Add the `FIELD_ENCRYPTION` block from `config/settings.py` and set the `FIELD_*` environment variables.
3. Generate keys with `python manage.py generate_encryption_key --count 2`.
4. Follow section 4 of the guide.

`config/test_settings.py` holds throw-away keys that are used ONLY by the automated tests. Never use them in production.
`customers/` is an example app that exercises every field type; keep it only for testing.
