import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "dev-only-insecure-key")
DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "secure_fields",
    "customers",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

WSGI_APPLICATION = "config.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

USE_TZ = True
TIME_ZONE = "UTC"
STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Field encryption -------------------------------------------------------------
# Values come from environment variables so that no key is ever stored in the code
# base or in the database.
FIELD_ENCRYPTION = {
    # "id:key,id:key" - every key that may still be needed to DECRYPT old data
    "KEYS": os.environ.get("FIELD_ENCRYPTION_KEYS", ""),
    # key used to ENCRYPT new data; must be one of the ids above
    "ACTIVE_KEY_ID": os.environ.get("FIELD_ENCRYPTION_ACTIVE_KEY_ID", ""),
    # separate key for blind indexes (never reuse an encryption key)
    "BLIND_INDEX_KEY": os.environ.get("FIELD_BLIND_INDEX_KEY", ""),
    # only True during a data migration window
    "ALLOW_PLAINTEXT_FALLBACK": os.environ.get("FIELD_ALLOW_PLAINTEXT_FALLBACK") == "1",
}
