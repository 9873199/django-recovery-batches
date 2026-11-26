import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables
from django_otp.models import Device, ThrottlingMixin, TimestampMixin

RECOVERY_CODE_PURPOSE = "recovery"


class BackupCodeBatch(models.Model):
    """
    A generation (epoch) of recovery codes.

    Only one batch can be active for a user and purpose at a time. Revoked
    batches are retained for audit purposes, but their devices and codes can no
    longer be used. ``is_active`` is nullable so the database can enforce
    uniqueness of the active slot while allowing any number of revoked batches.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="backup_code_batches",
    )
    batch_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    operation_id = models.CharField(max_length=255, unique=True)
    purpose = models.CharField(max_length=32, default=RECOVERY_CODE_PURPOSE)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    revoked_at = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(
        null=True,
        default=True,
        help_text=(
            "True for the current batch, None for a revoked batch. The "
            "database constraint allows only one True value per user."
        ),
    )
    superseded_by = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="superseded_batches",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "purpose", "is_active"],
                name="two_factor_unique_active_batch_per_purpose",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "purpose", "is_active"]),
        ]

    def __str__(self):
        state = "active" if self.is_active else "revoked"
        return f"{self.batch_id} ({state})"


class BackupCode(models.Model):
    """
    A single recovery code.

    ``code_hash`` is a keyed HMAC of the normalized code and the batch
    identifier. The raw code is never stored.
    """

    batch = models.ForeignKey(
        BackupCodeBatch,
        on_delete=models.CASCADE,
        related_name="codes",
    )
    code_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["batch", "code_hash"],
                name="two_factor_unique_backup_code_hash_per_batch",
            ),
        ]

    def __str__(self):
        return f"code for {self.batch_id} ({'used' if self.consumed_at else 'unused'})"


class RecoveryCodeDevice(TimestampMixin, ThrottlingMixin, Device):
    """
    Device wrapper around one recovery-code batch.

    The device is a real django-otp device so a successful redemption can be
    persisted in the session and checked by ``OTPMiddleware``. The persistent
    id therefore identifies a specific batch, not just the backup-code method.
    """

    batch = models.OneToOneField(
        BackupCodeBatch,
        on_delete=models.CASCADE,
        related_name="device",
    )

    def get_throttle_factor(self):
        return getattr(settings, "OTP_STATIC_THROTTLE_FACTOR", 1)

    @property
    def purpose(self):
        return self.batch.purpose

    @sensitive_variables('token')
    def verify_token(self, token):
        verify_allowed, _ = self.verify_is_allowed()
        if not verify_allowed:
            return False

        # Imported lazily to avoid a circular import at app-loading time.
        from .backup_codes import consume_recovery_code

        verified = consume_recovery_code(
            self.user,
            self.batch,
            token,
            purpose=self.batch.purpose,
        )
        if verified:
            self.throttle_reset(commit=False)
            self.set_last_used_timestamp(commit=False)
            self.save(
                update_fields=[
                    "throttling_failure_timestamp",
                    "throttling_failure_count",
                    "last_used_at",
                ]
            )
        else:
            self.throttle_increment()
        return verified
