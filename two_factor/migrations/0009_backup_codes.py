import uuid

import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('two_factor', '0008_delete_phonedevice'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='BackupCodeBatch',
            fields=[
                (
                    'id',
                    models.AutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name='ID',
                    ),
                ),
                (
                    'batch_id',
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        unique=True,
                    ),
                ),
                ('operation_id', models.CharField(max_length=255, unique=True)),
                ('purpose', models.CharField(default='recovery', max_length=32)),
                (
                    'created_at',
                    models.DateTimeField(
                        default=django.utils.timezone.now,
                        editable=False,
                    ),
                ),
                ('revoked_at', models.DateTimeField(blank=True, null=True)),
                (
                    'is_active',
                    models.BooleanField(
                        default=True,
                        help_text=(
                            'True for the current batch, None for a revoked '
                            'batch. The database constraint allows only one '
                            'True value per user.'
                        ),
                        null=True,
                    ),
                ),
                (
                    'superseded_by',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='superseded_batches',
                        to='two_factor.backupcodebatch',
                    ),
                ),
                (
                    'user',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='backup_code_batches',
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name='BackupCode',
            fields=[
                (
                    'id',
                    models.AutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name='ID',
                    ),
                ),
                ('code_hash', models.CharField(max_length=64)),
                (
                    'created_at',
                    models.DateTimeField(
                        default=django.utils.timezone.now,
                        editable=False,
                    ),
                ),
                ('consumed_at', models.DateTimeField(blank=True, null=True)),
                (
                    'batch',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='codes',
                        to='two_factor.backupcodebatch',
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name='RecoveryCodeDevice',
            fields=[
                (
                    'id',
                    models.AutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name='ID',
                    ),
                ),
                (
                    'name',
                    models.CharField(
                        help_text='The human-readable name of this device.',
                        max_length=64,
                    ),
                ),
                (
                    'confirmed',
                    models.BooleanField(
                        default=True,
                        help_text='Is this device ready for use?',
                    ),
                ),
                (
                    'throttling_failure_timestamp',
                    models.DateTimeField(
                        blank=True,
                        default=None,
                        help_text=(
                            'A timestamp of the last failed verification '
                            'attempt. Null if last attempt succeeded.'
                        ),
                        null=True,
                    ),
                ),
                (
                    'throttling_failure_count',
                    models.PositiveIntegerField(
                        default=0,
                        help_text='Number of successive failed attempts.',
                    ),
                ),
                (
                    'created_at',
                    models.DateTimeField(
                        auto_now_add=True,
                        blank=True,
                        help_text=(
                            'The date and time when this device was initially '
                            'created in the system.'
                        ),
                        null=True,
                    ),
                ),
                (
                    'last_used_at',
                    models.DateTimeField(
                        blank=True,
                        help_text=(
                            'The most recent date and time this device was used.'
                        ),
                        null=True,
                    ),
                ),
                (
                    'batch',
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='device',
                        to='two_factor.backupcodebatch',
                    ),
                ),
                (
                    'user',
                    models.ForeignKey(
                        help_text=(
                            'The user that this device belongs to.'
                        ),
                        on_delete=django.db.models.deletion.CASCADE,
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.AddConstraint(
            model_name='backupcodebatch',
            constraint=models.UniqueConstraint(
                fields=('user', 'purpose', 'is_active'),
                name='two_factor_unique_active_batch_per_purpose',
            ),
        ),
        migrations.AddIndex(
            model_name='backupcodebatch',
            index=models.Index(
                fields=['user', 'purpose', 'is_active'],
                name='two_factor__user_id_f71315_idx',
            ),
        ),
        migrations.AddConstraint(
            model_name='backupcode',
            constraint=models.UniqueConstraint(
                fields=('batch', 'code_hash'),
                name='two_factor_unique_backup_code_hash_per_batch',
            ),
        ),
    ]
