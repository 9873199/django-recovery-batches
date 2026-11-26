import atexit
import os
import shutil
import tempfile

from .settings import *  # noqa: F401,F403

_TEST_DB_DIR = tempfile.mkdtemp(prefix="two_factor_concurrency_")
atexit.register(lambda: shutil.rmtree(_TEST_DB_DIR, ignore_errors=True))

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.path.join(_TEST_DB_DIR, "db.sqlite3"),
        "TEST": {
            "NAME": os.path.join(_TEST_DB_DIR, "test_db.sqlite3"),
        },
        # IMMEDIATE makes SQLite acquire a write lock at transaction start,
        # which avoids deferred read-to-write upgrade failures in the
        # concurrency tests. The timeout lets the second writer wait.
        "OPTIONS": {
            "timeout": 30,
            "transaction_mode": "IMMEDIATE",
        },
    },
}
