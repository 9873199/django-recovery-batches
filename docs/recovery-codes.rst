Recovery Codes
==============

Batch generations
-----------------

Recovery codes are organized in *batches* (generations). A user has at most
one active batch per purpose. Every batch has a random ``batch_id``, a purpose
(currently ``recovery``), and an idempotency key for the form submission that
created it. The database enforces the single-active-batch-per-purpose
invariant with a unique constraint on ``(user, purpose, is_active)``.

The database stores only:

* the random batch identifier,
* a keyed HMAC-SHA256 digest of each normalized code, and
* usage metadata such as creation/consumption timestamps.

The raw codes are returned only in the successful generation response. They
are never written to the database, the session, the messages framework, logs,
or a later page. The normal backup-code page shows only the remaining count
and the creation time of the current batch.

Generation and idempotency
--------------------------

Each ``GET`` of the backup-code page issues a new server-signed
``operation_id``. The generation form submits that value with the request.

* A **new** operation id rotates the batch: every older active batch is
  revoked and the new batch is created in the same database transaction.
* Replaying the **same** operation id is idempotent. It does not rotate the
  batch, does not revoke the codes just displayed, and does not display the
  codes again. The replay page explicitly says that the codes cannot be shown
  again.
* Two browsers generating at the same time cannot both keep usable codes. The
  database transaction and the single-active-batch constraint serialize the
  changes; after both requests complete exactly one batch is active. If the
  operations are distinct, the last committed generation wins and the older
  batch is revoked.
* A generation failure rolls back the whole transaction: the previous batch
  remains active, no partial batch is left behind, and no codes are lost from
  the previous set.
* If the successful response is lost and the browser retries the same POST,
  the replay semantics apply. The server cannot recover raw codes because they
  were never stored. To obtain a new set, reload the page and intentionally
  generate a new batch; this invalidates the previous set.

The transaction that revokes the old batch and creates the new one also
removes any remaining plaintext legacy ``StaticToken`` rows for the user. It
does **not** delete the user's ``StaticDevice``.

Redemption
----------

A recovery code is valid only when all of the following match:

* the user,
* the specific batch (identified by the batch device's persistent id), and
* the batch purpose (``recovery``).

Codes are consumed with a conditional ``UPDATE`` that only succeeds while
``consumed_at`` is null. Two concurrent redemptions of the same code therefore
result in exactly one success.

The login view runs the backup-code form validation, the second-factor login,
and the database-backed session save inside one transaction. If anything after
consumption fails, the code consumption, device throttle reset, and login
session changes are rolled back together. This atomic link requires a
database-backed session store; with a cookie-based session the database code
consumption is still atomic, but the session cookie cannot participate in the
same transaction.

The backup-code step is bound to the recovery purpose and never falls back to
the user's primary TOTP device. Invalid codes, codes from a revoked batch,
codes belonging to another user, and a missing backup device all produce the
same generic invalid-token error.

Legacy ``StaticDevice`` migration
---------------------------------

Before this feature, backup codes were stored as plaintext
``django_otp.plugins.otp_static`` ``StaticToken`` rows. Migration
``two_factor.0010_migrate_legacy_backup_codes`` converts them:

1. For each user, inside a per-user transaction, the migration reads the
   existing plaintext tokens.
2. It creates a hashed batch and the matching ``RecoveryCodeDevice``.
3. Only after the hashed material is written does it delete the
   ``StaticToken`` rows.
4. The ``StaticDevice`` itself is never deleted. It remains for compatibility
   and auditability, but it no longer contains plaintext codes.

If a user cannot be migrated, the per-user transaction is rolled back. The
data migration reports the user id and a safe reason (never a code), and keeps
that user's legacy tokens. At login time the application also attempts a lazy
migration for users who still have legacy tokens. If that fails, the legacy
``StaticDevice`` verification path is used as a compatibility fallback so the
user is not locked out. The fallback only applies while no hashed batch is
active.

Once a new hashed batch is active, any leftover legacy tokens are considered
superseded and are removed. Old codes from a revoked batch cannot be redeemed.

The migration can be retried or inspected with the management command:

.. code-block:: console

    $ python manage.py migrate_backup_codes --dry-run
    $ python manage.py migrate_backup_codes
    $ python manage.py migrate_backup_codes --user-id 42
    $ python manage.py migrate_backup_codes --fail-fast

By default the command reports failures and continues, leaving failed users'
plaintext tokens untouched. ``--fail-fast`` rolls back the whole command
transaction on the first failure.

The data migration is intentionally one-way. Because only irreversible
digests are stored, raw codes cannot be reconstructed if the new tables are
dropped by reversing the migration.

Compatibility notes
~~~~~~~~~~~~~~~~~~~

* ``user_verified`` now receives a ``RecoveryCodeDevice`` for new and migrated
  recovery codes. The device name remains ``backup``, so checks such as
  ``device.name == 'backup'`` keep working. Replace checks that rely on
  ``isinstance(device, StaticDevice)``.
* The backup-code management page no longer displays existing codes. Codes are
  shown only once, in the response that generates them. Users who need to see
  codes must generate a new set.
* Custom backup-code templates should use the ``remaining_codes`` and
  ``batch`` context values instead of iterating over ``device.token_set``.
* ``django_otp.plugins.otp_static`` must remain installed while legacy
  migration or fallback is needed.
* Migrated legacy codes keep the entropy of the original codes. If your old
  deployment used short codes, generate a new batch after migration to get
  the full-strength codes.
* Set ``TWO_FACTOR_RECOVERY_CODE_LEGACY_FALLBACK = False`` after you have
  verified that all users are migrated to reject any remaining legacy codes.

Settings
--------

``TWO_FACTOR_RECOVERY_CODE_COUNT`` (default: ``10``)
  Number of codes in a newly generated batch.

``TWO_FACTOR_RECOVERY_CODE_PEPPER`` (default: ``SECRET_KEY``)
  Secret used to key the stored HMAC digests. Keep it stable and secret.
  Changing it invalidates every existing recovery code. A dedicated stable
  value is recommended so that a ``SECRET_KEY`` rotation does not invalidate
  recovery codes.

``TWO_FACTOR_RECOVERY_CODE_LEGACY_FALLBACK`` (default: ``True``)
  Allow legacy plaintext ``StaticToken`` verification when no hashed batch is
  active and migration fails. Set to ``False`` after migration to require the
  new hashed path.

Concurrency verification
------------------------

The repository includes threaded tests with a fixed clock and explicit
barriers for concurrent generation and redemption. They require a shared
database, so run them with the file-backed SQLite settings:

.. code-block:: console

    $ python -m django test tests.test_recovery_concurrency \
        --settings=tests.settings_concurrency

The settings use SQLite ``transaction_mode=IMMEDIATE`` and a file-backed test
database; the default in-memory test database skips these tests.
