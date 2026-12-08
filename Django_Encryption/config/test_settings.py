from .settings import *  # noqa: F401,F403

# Throw-away keys, used ONLY by the automated tests. Never use them in production.
FIELD_ENCRYPTION = {
    "KEYS": {"t1": "zVlzyoNIEoNqoPQCeaHYStuBuGnrOIUmsZaIMSx5d1k="},
    "ACTIVE_KEY_ID": "t1",
    "BLIND_INDEX_KEY": "kIW3SbiXHZUIUOBbNOObs_4v1TCIl2oPVZ-xZVZnFag=",
    "ALLOW_PLAINTEXT_FALLBACK": False,
}
