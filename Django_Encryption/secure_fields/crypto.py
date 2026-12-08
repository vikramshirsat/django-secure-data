"""Cryptographic primitives used by the encrypted model fields.

* Encryption:  AES-256-GCM (authenticated encryption), random 96-bit nonce.
* Blind index: HMAC-SHA256 with its own key (used for exact-match lookups).
* Keys:        read from settings.FIELD_ENCRYPTION (normally filled from
               environment variables). Several keys may be configured at once,
               which is what makes key rotation possible.

Stored format of an encrypted value (plain text, safe for a TEXT column)::

    enc1$<key_id>$<urlsafe-base64(nonce + ciphertext + tag)>
"""

import base64
import hashlib
import hmac
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

PREFIX = "enc1"  # format / version marker
SEPARATOR = "$"
KEY_SIZE = 32  # bytes -> AES-256
NONCE_SIZE = 12  # bytes -> 96-bit nonce, the size recommended for GCM
TAG_SIZE = 16  # bytes -> GCM authentication tag
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

_plaintext_override = False


class EncryptionError(Exception):
    """Base class for all errors raised by this package."""


class DecryptionError(EncryptionError):
    """A stored value could not be decrypted or failed authentication."""


@dataclass(frozen=True)
class Keyring:
    aead: dict  # key_id -> AESGCM instance
    active_key_id: str  # key used for every new encryption
    blind_index_key: bytes  # None when blind indexes are not used
    allow_plaintext_fallback: bool


def generate_key():
    """Return a new random 256-bit key as URL-safe base64 text."""
    return base64.urlsafe_b64encode(os.urandom(KEY_SIZE)).decode("ascii")


def _decode_key(label, text):
    try:
        raw = base64.b64decode(str(text).strip(), altchars=b"-_", validate=True)
    except ValueError as exc:  # binascii.Error is a ValueError subclass
        raise ImproperlyConfigured(
            f"FIELD_ENCRYPTION: {label} is not valid URL-safe base64."
        ) from exc
    if len(raw) != KEY_SIZE:
        raise ImproperlyConfigured(
            f"FIELD_ENCRYPTION: {label} must decode to exactly {KEY_SIZE} bytes "
            f"(got {len(raw)})."
        )
    return raw


def _parse_keys(value):
    if isinstance(value, dict):
        return dict(value)
    if not isinstance(value, str):
        raise ImproperlyConfigured(
            "FIELD_ENCRYPTION['KEYS'] must be a dict or an 'id:key,id:key' string."
        )
    pairs = {}
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        key_id, separator, material = item.partition(":")
        key_id = key_id.strip()
        if not separator:
            raise ImproperlyConfigured(
                "FIELD_ENCRYPTION['KEYS'] entries must look like 'key_id:base64key'."
            )
        if key_id in pairs:
            raise ImproperlyConfigured(
                f"FIELD_ENCRYPTION: duplicate key id '{key_id}'."
            )
        pairs[key_id] = material
    return pairs


@lru_cache(maxsize=1)
def get_keyring():
    """Validate settings.FIELD_ENCRYPTION once and cache the result."""
    config = getattr(settings, "FIELD_ENCRYPTION", None)
    if not config:
        raise ImproperlyConfigured("settings.FIELD_ENCRYPTION is not defined.")
    raw_keys = _parse_keys(config.get("KEYS", ""))
    if not raw_keys:
        raise ImproperlyConfigured(
            "FIELD_ENCRYPTION['KEYS'] is empty. Create one with "
            "'python manage.py generate_encryption_key'."
        )
    aead, key_material = {}, []
    for key_id, text in raw_keys.items():
        if not _KEY_ID_RE.match(key_id):
            raise ImproperlyConfigured(
                f"FIELD_ENCRYPTION: invalid key id {key_id!r} "
                "(use 1-32 letters, digits, '-' or '_')."
            )
        material = _decode_key(f"key '{key_id}'", text)
        key_material.append(material)
        aead[key_id] = AESGCM(material)
    active = str(config.get("ACTIVE_KEY_ID", "")).strip()
    if active not in aead:
        raise ImproperlyConfigured(
            "FIELD_ENCRYPTION['ACTIVE_KEY_ID'] must name one of the configured keys."
        )
    blind_key = None
    if config.get("BLIND_INDEX_KEY"):
        blind_key = _decode_key("BLIND_INDEX_KEY", config["BLIND_INDEX_KEY"])
        if blind_key in key_material:
            raise ImproperlyConfigured(
                "FIELD_ENCRYPTION['BLIND_INDEX_KEY'] must differ from every "
                "encryption key."
            )
    return Keyring(
        aead=aead,
        active_key_id=active,
        blind_index_key=blind_key,
        allow_plaintext_fallback=bool(config.get("ALLOW_PLAINTEXT_FALLBACK", False)),
    )


@contextmanager
def allow_plaintext_fallback():
    """Temporarily accept un-encrypted stored values (used by management commands)."""
    global _plaintext_override
    previous = _plaintext_override
    _plaintext_override = True
    try:
        yield
    finally:
        _plaintext_override = previous


def is_encrypted(value):
    return isinstance(value, str) and value.startswith(PREFIX + SEPARATOR)


def stored_key_id(value):
    """Return the key id a stored value was encrypted with (None if not encrypted)."""
    if not is_encrypted(value):
        return None
    parts = value.split(SEPARATOR, 2)
    return parts[1] if len(parts) == 3 else None


def encrypt_text(plaintext, context):
    """Encrypt text with the active key. `context` is authenticated, not secret."""
    keyring = get_keyring()
    key_id = keyring.active_key_id
    nonce = os.urandom(NONCE_SIZE)
    sealed = keyring.aead[key_id].encrypt(
        nonce, plaintext.encode("utf-8"), context.encode("utf-8")
    )
    token = base64.urlsafe_b64encode(nonce + sealed).decode("ascii")
    return SEPARATOR.join((PREFIX, key_id, token))


def decrypt_text(value, context):
    """Decrypt a stored value; raise DecryptionError if anything is wrong."""
    keyring = get_keyring()
    if not is_encrypted(value):
        if _plaintext_override or keyring.allow_plaintext_fallback:
            return value if isinstance(value, str) else str(value)
        raise DecryptionError(
            "Stored value is not encrypted. If this column held plain data before "
            "encryption was enabled, follow the data-migration procedure."
        )
    parts = value.split(SEPARATOR, 2)
    if len(parts) != 3:
        raise DecryptionError("Malformed encrypted value.")
    _, key_id, token = parts
    aead = keyring.aead.get(key_id)
    if aead is None:
        raise DecryptionError(
            f"Value was encrypted with key '{key_id}', which is not configured in "
            "FIELD_ENCRYPTION['KEYS']."
        )
    try:
        blob = base64.b64decode(token, altchars=b"-_", validate=True)
        if len(blob) < NONCE_SIZE + TAG_SIZE:
            raise ValueError("ciphertext too short")
        plaintext = aead.decrypt(
            blob[:NONCE_SIZE], blob[NONCE_SIZE:], context.encode("utf-8")
        )
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError(
            "Decryption failed: wrong key, wrong field, or the stored data was "
            "modified."
        ) from exc


def blind_index(value, context):
    """Deterministic keyed hash (hex) used for exact-match lookups."""
    key = get_keyring().blind_index_key
    if key is None:
        raise ImproperlyConfigured(
            "FIELD_ENCRYPTION['BLIND_INDEX_KEY'] is required to use BlindIndexField."
        )
    message = context.encode("utf-8") + b"\x00" + value.encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()
