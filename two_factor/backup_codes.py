import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field
from uuid import uuid4

from django.apps import apps as django_apps
from django.conf import settings
from django.core import signing
from django.db import IntegrityError, OperationalError, transaction
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.views.decorators.debug import sensitive_variables

from .models import RECOVERY_CODE_PURPOSE

GENERATION_SALT = "two_factor.backup_codes.generation"
CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
CODE_LENGTH = 12
CODE_GROUP_SIZE = 4
MAX_NORMALIZED_CODE_LENGTH = 128
MAX_GENERATION_ATTEMPTS = 5
MAX_CONSUME_ATTEMPTS = 3


class RecoveryCodeError(Exception):
    pass


class RecoveryCodeGenerationError(RecoveryCodeError):
    pass


class LegacyMigrationError(RecoveryCodeError):
    pass


class _BatchRevoked(Exception):
    """Internal signal used to roll back a consumption after a batch race."""


@dataclass
class GenerationResult:
    batch: object
    codes: list[str] | None
    created: bool


@dataclass
class MigrationReport:
    migrated_users: int = 0
    migrated_tokens: int = 0
    skipped_users: int = 0
    failed: list[tuple[int, str]] = field(default_factory=list)
    dry_run: bool = False


@dataclass
class _UserMigration:
    status: str  # "migrated", "skipped" or "empty"
    token_count: int
    batch: object | None


@sensitive_variables('value')
def normalize_code(value):
    """Return the canonical form used for hashing and comparison."""
    if value is None:
        return ""
    value = str(value).strip().lower()
    value = re.sub(r"[\s\-_]+", "", value)
    if not value or len(value) > MAX_NORMALIZED_CODE_LENGTH:
        return ""
    return value


@sensitive_variables('value')
def format_code(value):
    """Group a raw generated code for display, e.g. ``abcd-efgh-ijkl``."""
    return "-".join(
        value[index:index + CODE_GROUP_SIZE]
        for index in range(0, len(value), CODE_GROUP_SIZE)
    )


def generate_raw_code():
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


def _pepper():
    pepper = getattr(settings, "TWO_FACTOR_RECOVERY_CODE_PEPPER", None)
    return force_bytes(pepper or settings.SECRET_KEY)


@sensitive_variables('raw_code', 'normalized', 'message')
def hash_code(batch_id, purpose, raw_code):
    """
    Produce the irreversible material stored for a recovery code.

    The batch id and purpose are part of the message, so the same code in two
    batches produces different material and a code cannot be replayed against
    another purpose.
    """
    normalized = normalize_code(raw_code)
    message = f"{batch_id}:{purpose}:{normalized}".encode("utf-8")
    return hmac.new(_pepper(), message, hashlib.sha256).hexdigest()


def create_generation_operation_id(user):
    """
    Create an opaque, server-signed idempotency key for one generation form.

    The key contains no recovery code and is only used to recognize a retry of
    the same submission.
    """
    payload = {"u": user.pk, "n": secrets.token_hex(16)}
    return signing.dumps(payload, salt=GENERATION_SALT, compress=True)


def validate_generation_operation_id(value, user):
    if not value:
        return False
    try:
        payload = signing.loads(value, salt=GENERATION_SALT)
    except signing.BadSignature:
        return False
    return payload.get("u") == user.pk and isinstance(payload.get("n"), str)


def recovery_code_count():
    count = getattr(settings, "TWO_FACTOR_RECOVERY_CODE_COUNT", 10)
    try:
        count = int(count)
    except (TypeError, ValueError):
        count = 10
    return max(1, count)


def legacy_fallback_enabled():
    return getattr(settings, "TWO_FACTOR_RECOVERY_CODE_LEGACY_FALLBACK", True)


def _legacy_models():
    if not django_apps.is_installed("django_otp.plugins.otp_static"):
        return None, None
    from django_otp.plugins.otp_static.models import StaticDevice, StaticToken

    return StaticDevice, StaticToken


def get_active_batch(user, purpose=RECOVERY_CODE_PURPOSE):
    if not user or not getattr(user, "is_authenticated", False):
        return None
    from .models import BackupCodeBatch

    return (
        BackupCodeBatch.objects.filter(
            user=user,
            is_active=True,
            purpose=purpose,
            revoked_at__isnull=True,
        )
        .order_by("-created_at")
        .first()
    )


def remaining_recovery_codes(user, purpose=RECOVERY_CODE_PURPOSE):
    if not user or not getattr(user, "is_authenticated", False):
        return 0
    batch = get_active_batch(user, purpose)
    if batch is not None:
        return batch.codes.filter(consumed_at__isnull=True).count()

    _, StaticToken = _legacy_models()
    if StaticToken is not None and legacy_fallback_enabled():
        return StaticToken.objects.filter(device__user=user).count()
    return 0


def _legacy_tokens_exist(user):
    _, StaticToken = _legacy_models()
    if StaticToken is None:
        return False
    return StaticToken.objects.filter(device__user=user).exists()


def _first_legacy_device(user):
    StaticDevice, _ = _legacy_models()
    if StaticDevice is None:
        return None
    return (
        StaticDevice.objects.filter(user=user, token_set__isnull=False)
        .distinct()
        .order_by("pk")
        .first()
    )


def _delete_legacy_tokens(user):
    """Remove plaintext legacy tokens without deleting the user's device."""
    _, StaticToken = _legacy_models()
    if StaticToken is not None:
        StaticToken.objects.filter(device__user=user).delete()


def _disable_legacy_devices(user):
    """
    Keep legacy StaticDevice rows for audit but stop treating them as devices.
    """
    StaticDevice, _ = _legacy_models()
    if StaticDevice is not None:
        StaticDevice.objects.filter(user=user).update(confirmed=False)


def _ensure_device_for_batch(batch):
    from .models import RecoveryCodeDevice

    device = RecoveryCodeDevice.objects.filter(batch=batch).first()
    if device is not None:
        return device
    try:
        return RecoveryCodeDevice.objects.create(
            user=batch.user,
            name="backup",
            batch=batch,
            confirmed=True,
        )
    except IntegrityError:
        return RecoveryCodeDevice.objects.filter(batch=batch).first()


def revoke_all_recovery_codes(user):
    """
    Revoke every active recovery-code batch for a user.

    Used when two-factor authentication is disabled. Batches are retained as
    revoked for audit, while their devices are unconfirmed and any plaintext
    legacy tokens are removed.
    """
    from .models import BackupCodeBatch, RecoveryCodeDevice

    with transaction.atomic():
        active_batches = list(
            BackupCodeBatch.objects.select_for_update().filter(
                user=user,
                is_active=True,
            )
        )
        now = timezone.now()
        for batch in active_batches:
            batch.is_active = None
            batch.revoked_at = now
            batch.save(update_fields=["is_active", "revoked_at"])
        if active_batches:
            RecoveryCodeDevice.objects.filter(
                batch__in=active_batches
            ).update(confirmed=False)
        _delete_legacy_tokens(user)
        _disable_legacy_devices(user)


def ensure_backup_device(user, purpose=RECOVERY_CODE_PURPOSE):
    """
    Return the device representing the user's current recovery-code batch.

    If no batch exists but legacy ``StaticDevice`` tokens do, try to migrate
    them first. If that migration fails (or the setting disables the new path),
    fall back to the legacy device so existing users are not locked out. The
    legacy fallback is only available for the recovery purpose.
    """
    if not user or not getattr(user, "is_authenticated", False):
        return None

    batch = get_active_batch(user, purpose)
    if batch is not None:
        return _ensure_device_for_batch(batch)

    if purpose != RECOVERY_CODE_PURPOSE or not legacy_fallback_enabled():
        return None
    if not _legacy_tokens_exist(user):
        return None

    try:
        migrated = migrate_legacy_tokens_for_user(user, purpose=purpose)
    except Exception:
        migrated = None
    if migrated is not None:
        device = _ensure_device_for_batch(migrated)
        if device is not None:
            return device

    return _first_legacy_device(user)


@sensitive_variables('raw_codes', 'codes')
def generate_backup_code_batch(
    user,
    operation_id,
    number_of_codes=None,
    purpose=RECOVERY_CODE_PURPOSE,
):
    """
    Create a new code batch and revoke every older batch in one transaction.

    Replaying the same ``operation_id`` returns the existing batch with
    ``codes=None``. A new operation id intentionally rotates the batch. The
    raw codes are returned only to the caller and are never persisted.
    """
    from .models import BackupCode, BackupCodeBatch, RecoveryCodeDevice

    if not operation_id:
        raise RecoveryCodeGenerationError("A generation operation id is required.")
    if not user or not getattr(user, "is_authenticated", False):
        raise RecoveryCodeGenerationError("An authenticated user is required.")

    count = recovery_code_count() if number_of_codes is None else int(number_of_codes)
    if count < 1:
        raise RecoveryCodeGenerationError("At least one recovery code is required.")

    last_error = None
    for attempt in range(MAX_GENERATION_ATTEMPTS):
        try:
            with transaction.atomic():
                existing = (
                    BackupCodeBatch.objects.select_for_update()
                    .filter(user=user, operation_id=operation_id)
                    .first()
                )
                if existing is not None:
                    return GenerationResult(batch=existing, codes=None, created=False)

                active_batches = list(
                    BackupCodeBatch.objects.select_for_update().filter(
                        user=user,
                        is_active=True,
                        purpose=purpose,
                    )
                )
                now = timezone.now()
                for old_batch in active_batches:
                    old_batch.is_active = None
                    old_batch.revoked_at = now
                    old_batch.save(update_fields=["is_active", "revoked_at"])
                if active_batches:
                    RecoveryCodeDevice.objects.filter(
                        batch__in=active_batches
                    ).update(confirmed=False)

                # Any surviving plaintext legacy tokens are superseded by this
                # generation. The StaticDevice itself is intentionally kept.
                _delete_legacy_tokens(user)
                _disable_legacy_devices(user)

                raw_codes = set()
                while len(raw_codes) < count:
                    raw_codes.add(generate_raw_code())
                raw_codes = list(raw_codes)

                batch = BackupCodeBatch.objects.create(
                    user=user,
                    operation_id=operation_id,
                    purpose=purpose,
                    created_at=now,
                    is_active=True,
                )
                BackupCode.objects.bulk_create(
                    [
                        BackupCode(
                            batch=batch,
                            code_hash=hash_code(batch.batch_id, purpose, raw_code),
                            created_at=now,
                        )
                        for raw_code in raw_codes
                    ]
                )
                RecoveryCodeDevice.objects.create(
                    user=user,
                    name="backup",
                    batch=batch,
                    confirmed=True,
                )
                for old_batch in active_batches:
                    old_batch.superseded_by = batch
                    old_batch.save(update_fields=["superseded_by"])

                return GenerationResult(
                    batch=batch,
                    codes=[format_code(raw_code) for raw_code in raw_codes],
                    created=True,
                )
        except IntegrityError as exc:
            last_error = exc
            existing = BackupCodeBatch.objects.filter(
                user=user,
                operation_id=operation_id,
            ).first()
            if existing is not None:
                return GenerationResult(batch=existing, codes=None, created=False)
            # Another generation won the active slot. Retry so this operation
            # can revoke it and become the single active batch.
            continue
        except OperationalError as exc:
            last_error = exc
            if attempt == MAX_GENERATION_ATTEMPTS - 1:
                break
            time.sleep(0.02 * (attempt + 1))

    raise RecoveryCodeGenerationError(
        "The recovery-code batch could not be generated."
    ) from last_error


@sensitive_variables('raw_code', 'normalized', 'digest')
def consume_recovery_code(user, batch, raw_code, purpose=RECOVERY_CODE_PURPOSE):
    """
    Atomically consume one code from a specific active batch.

    The update is conditional on ``consumed_at`` being null, so two concurrent
    redemptions of the same code result in exactly one success. The batch is
    re-checked after the update; if it was revoked concurrently, the update is
    rolled back through an inner savepoint.
    """
    from .models import BackupCode, BackupCodeBatch

    if not user or not getattr(user, "is_authenticated", False):
        return False
    if batch is None or not raw_code:
        return False
    normalized = normalize_code(raw_code)
    if not normalized:
        return False

    for attempt in range(MAX_CONSUME_ATTEMPTS):
        try:
            with transaction.atomic():
                active = (
                    BackupCodeBatch.objects.select_for_update()
                    .filter(
                        pk=batch.pk,
                        user=user,
                        is_active=True,
                        revoked_at__isnull=True,
                        purpose=purpose,
                    )
                    .first()
                )
                if active is None:
                    return False

                digest = hash_code(active.batch_id, active.purpose, normalized)
                consumed = BackupCode.objects.filter(
                    batch=active,
                    code_hash=digest,
                    consumed_at__isnull=True,
                ).update(consumed_at=timezone.now())
                if consumed != 1:
                    return False

                if not BackupCodeBatch.objects.filter(
                    pk=active.pk,
                    is_active=True,
                    revoked_at__isnull=True,
                    purpose=purpose,
                ).exists():
                    raise _BatchRevoked()
            return True
        except _BatchRevoked:
            return False
        except OperationalError:
            # SQLite can report a lock while another writer commits. The
            # transaction was rolled back, so retrying is safe. After the
            # retries the caller receives the generic invalid-token result.
            if attempt == MAX_CONSUME_ATTEMPTS - 1:
                return False
            time.sleep(0.02 * (attempt + 1))


def _legacy_users(registry, db_alias, user_ids):
    if not registry.is_installed("django_otp.plugins.otp_static"):
        return []
    StaticDevice = registry.get_model("otp_static", "StaticDevice")
    queryset = (
        StaticDevice.objects.using(db_alias)
        .values_list("user_id", flat=True)
        .distinct()
        .order_by("user_id")
    )
    if user_ids is not None:
        queryset = queryset.filter(user_id__in=user_ids)
    return list(queryset)


@sensitive_variables(
    'raw_tokens',
    'normalized_tokens',
    'raw_token',
    'normalized',
)
def _migrate_legacy_user(
    user_id,
    registry,
    db_alias,
    *,
    purpose=RECOVERY_CODE_PURPOSE,
    dry_run=False,
):
    if not registry.is_installed("django_otp.plugins.otp_static"):
        return _UserMigration(status="empty", token_count=0, batch=None)

    StaticToken = registry.get_model("otp_static", "StaticToken")
    StaticDevice = registry.get_model("otp_static", "StaticDevice")
    BackupCodeBatch = registry.get_model("two_factor", "BackupCodeBatch")
    BackupCode = registry.get_model("two_factor", "BackupCode")
    RecoveryCodeDevice = registry.get_model("two_factor", "RecoveryCodeDevice")

    with transaction.atomic(using=db_alias):
        active = (
            BackupCodeBatch.objects.using(db_alias)
            .select_for_update()
            .filter(user_id=user_id, is_active=True, purpose=purpose)
            .first()
        )
        if active is not None:
            token_count = StaticToken.objects.using(db_alias).filter(
                device__user_id=user_id
            ).count()
            if not dry_run:
                # A newer batch supersedes any remaining plaintext legacy
                # codes. Remove the legacy material without deleting the
                # StaticDevice itself.
                StaticToken.objects.using(db_alias).filter(
                    device__user_id=user_id
                ).delete()
                StaticDevice.objects.using(db_alias).filter(
                    user_id=user_id
                ).update(confirmed=False)
            return _UserMigration(status="skipped", token_count=token_count, batch=active)

        raw_tokens = list(
            StaticToken.objects.using(db_alias)
            .filter(device__user_id=user_id)
            .values_list("token", flat=True)
        )
        if not raw_tokens:
            return _UserMigration(status="empty", token_count=0, batch=None)

        normalized_tokens = []
        seen = set()
        for raw_token in raw_tokens:
            normalized = normalize_code(raw_token)
            if not normalized:
                raise LegacyMigrationError(
                    f"Legacy recovery-code material for user {user_id} is empty."
                )
            if normalized not in seen:
                seen.add(normalized)
                normalized_tokens.append(normalized)

        operation_id = f"legacy-static-user:{user_id}"
        existing = (
            BackupCodeBatch.objects.using(db_alias)
            .filter(operation_id=operation_id)
            .first()
        )
        if existing is not None:
            if existing.is_active:
                # The active-batch check above normally handles this, but keep
                # the guard for callers using historical model state.
                if not dry_run:
                    StaticToken.objects.using(db_alias).filter(
                        device__user_id=user_id
                    ).delete()
                    StaticDevice.objects.using(db_alias).filter(
                        user_id=user_id
                    ).update(confirmed=False)
                return _UserMigration(
                    status="skipped",
                    token_count=len(normalized_tokens),
                    batch=existing,
                )
            # A retired legacy batch must not be returned as the current
            # generation. Create a fresh batch from any remaining tokens.
            operation_id = f"legacy-static-user:{user_id}:{uuid4().hex}"

        if dry_run:
            return _UserMigration(
                status="migrated",
                token_count=len(normalized_tokens),
                batch=None,
            )

        now = timezone.now()
        batch = BackupCodeBatch.objects.using(db_alias).create(
            user_id=user_id,
            operation_id=operation_id,
            purpose=purpose,
            created_at=now,
            is_active=True,
        )
        BackupCode.objects.using(db_alias).bulk_create(
            [
                BackupCode(
                    batch=batch,
                    code_hash=hash_code(batch.batch_id, purpose, raw_token),
                    created_at=now,
                )
                for raw_token in normalized_tokens
            ]
        )
        RecoveryCodeDevice.objects.using(db_alias).create(
            user_id=user_id,
            name="backup",
            batch=batch,
            confirmed=True,
        )
        # Only the plaintext tokens are removed. The StaticDevice remains in
        # place for compatibility and auditability.
        StaticToken.objects.using(db_alias).filter(
            device__user_id=user_id
        ).delete()
        StaticDevice.objects.using(db_alias).filter(
            user_id=user_id
        ).update(confirmed=False)
        return _UserMigration(
            status="migrated",
            token_count=len(normalized_tokens),
            batch=batch,
        )


def migrate_legacy_tokens_for_user(
    user,
    purpose=RECOVERY_CODE_PURPOSE,
    apps_registry=None,
    db_alias="default",
):
    """
    Lazily migrate one user's plaintext StaticToken rows into a hashed batch.

    Returns the active batch on success (including when another transaction
    already migrated the user), or ``None`` when there is nothing to migrate.
    """
    registry = apps_registry or django_apps
    last_error = None
    for attempt in range(MAX_GENERATION_ATTEMPTS):
        try:
            result = _migrate_legacy_user(
                user.pk,
                registry,
                db_alias,
                purpose=purpose,
            )
            if result.status == "empty":
                return None
            return result.batch
        except IntegrityError as exc:
            last_error = exc
            BackupCodeBatch = registry.get_model("two_factor", "BackupCodeBatch")
            active = (
                BackupCodeBatch.objects.using(db_alias)
                .filter(user_id=user.pk, is_active=True)
                .first()
            )
            if active is not None:
                return active
        except OperationalError as exc:
            last_error = exc
            time.sleep(0.02 * (attempt + 1))
    raise LegacyMigrationError(
        f"Could not migrate legacy recovery codes for user {user.pk}."
    ) from last_error


def _run_legacy_migration(
    registry,
    db_alias,
    user_ids,
    dry_run,
    continue_on_error,
):
    report = MigrationReport(dry_run=dry_run)

    for user_id in _legacy_users(registry, db_alias, user_ids):
        try:
            result = _migrate_legacy_user(
                user_id,
                registry,
                db_alias,
                dry_run=dry_run,
            )
        except Exception as exc:
            if not continue_on_error:
                raise
            if isinstance(exc, LegacyMigrationError):
                reason = str(exc)
            else:
                reason = type(exc).__name__
            report.failed.append((user_id, reason))
            continue

        if result.status == "migrated":
            report.migrated_users += 1
            report.migrated_tokens += result.token_count
        elif result.status == "skipped":
            report.skipped_users += 1

    return report


def migrate_legacy_backup_codes(
    apps_registry=None,
    db_alias="default",
    *,
    user_ids=None,
    dry_run=False,
    continue_on_error=False,
):
    """
    Migrate all legacy StaticToken rows into hashed recovery-code batches.

    Migration is atomic per user. With ``continue_on_error`` a failed user is
    reported and left untouched (including their plaintext tokens), so the
    runtime legacy fallback can still verify them. Without it the first error
    aborts the whole migration transaction, rolling back all users.
    """
    registry = apps_registry or django_apps
    if continue_on_error:
        return _run_legacy_migration(
            registry,
            db_alias,
            user_ids,
            dry_run,
            continue_on_error,
        )

    with transaction.atomic(using=db_alias):
        return _run_legacy_migration(
            registry,
            db_alias,
            user_ids,
            dry_run,
            continue_on_error,
        )
