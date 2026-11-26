import io
import json
import logging
from contextlib import redirect_stdout
from datetime import datetime, timezone as datetime_timezone
from importlib import import_module
from types import SimpleNamespace
from unittest import mock

from django.apps import apps as django_apps
from django.contrib.messages import get_messages
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.util import random_hex
from freezegun import freeze_time

from two_factor.backup_codes import (
    LegacyMigrationError, consume_recovery_code,
    generate_backup_code_batch, migrate_legacy_backup_codes,
    migrate_legacy_tokens_for_user,
)
from two_factor.models import (
    BackupCode, BackupCodeBatch, RecoveryCodeDevice,
)

from .utils import UserMixin, totp_str

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime_timezone.utc)


class RecoveryCodeTestMixin(UserMixin):
    def setUp(self):
        super().setUp()
        self.user = self.create_user()
        self.totp_device = self.enable_otp(self.user)
        self.login_user()

    def generate(self, user=None, operation_id='operation-1', count=3):
        kwargs = {}
        if count is not None:
            kwargs['number_of_codes'] = count
        return generate_backup_code_batch(
            user or self.user,
            operation_id,
            **kwargs,
        )

    def new_client(self):
        return self.client_class()

    def login_with_backup_code(self, code, user=None, client=None):
        client = client or self.new_client()
        user = user or self.user
        login_url = reverse('two_factor:login')
        client.post(login_url, {
            'auth-username': user.get_username(),
            'auth-password': 'secret',
            'login_view-current_step': 'auth',
        })
        client.post(login_url, {'wizard_goto_step': 'backup'})
        return client.post(login_url, {
            'backup-otp_token': code,
            'login_view-current_step': 'backup',
        })

    def post_generation(self, operation_id=None):
        url = reverse('two_factor:backup_tokens')
        if operation_id is None:
            response = self.client.get(url)
            operation_id = response.context['operation_id']
        return self.client.post(url, {'operation_id': operation_id})


class GenerationTests(RecoveryCodeTestMixin, TestCase):
    def test_generation_hashes_codes_and_keeps_one_active_batch(self):
        with freeze_time(FIXED_NOW):
            result = self.generate(count=4)

        self.assertTrue(result.created)
        self.assertEqual(4, len(result.codes))
        self.assertTrue(result.batch.is_active)
        self.assertEqual('recovery', result.batch.purpose)
        self.assertEqual(FIXED_NOW, result.batch.created_at)
        self.assertEqual(4, result.batch.codes.count())
        self.assertEqual(
            1,
            BackupCodeBatch.objects.filter(
                user=self.user, is_active=True
            ).count(),
        )

        for code in result.codes:
            normalized = code.replace('-', '')
            for stored in BackupCode.objects.filter(batch=result.batch):
                self.assertNotIn(normalized, stored.code_hash)

    def test_same_operation_is_idempotent(self):
        first = self.generate(operation_id='same', count=3)
        second = self.generate(operation_id='same', count=3)

        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertIsNone(second.codes)
        self.assertEqual(first.batch.pk, second.batch.pk)
        self.assertEqual(3, first.batch.codes.filter(consumed_at__isnull=True).count())
        self.assertTrue(consume_recovery_code(self.user, first.batch, first.codes[0]))

    def test_new_operation_revokes_entire_old_batch(self):
        old = self.generate(operation_id='old', count=3)
        new = self.generate(operation_id='new', count=3)
        old.batch.refresh_from_db()
        old_device = RecoveryCodeDevice.objects.get(batch=old.batch)

        self.assertFalse(old.batch.is_active)
        self.assertIsNotNone(old.batch.revoked_at)
        self.assertEqual(new.batch.pk, old.batch.superseded_by_id)
        self.assertFalse(old_device.confirmed)
        self.assertEqual(
            1,
            BackupCodeBatch.objects.filter(
                user=self.user, is_active=True
            ).count(),
        )
        self.assertFalse(consume_recovery_code(self.user, old.batch, old.codes[0]))
        self.assertTrue(consume_recovery_code(self.user, new.batch, new.codes[0]))

    def test_active_batch_is_scoped_by_purpose(self):
        recovery = self.generate(operation_id='recovery-op', count=1)
        other = generate_backup_code_batch(
            self.user,
            'other-op',
            1,
            purpose='other',
        )

        self.assertTrue(recovery.batch.is_active)
        self.assertTrue(other.batch.is_active)

        newer = self.generate(operation_id='recovery-op-2', count=1)

        recovery.batch.refresh_from_db()
        other.batch.refresh_from_db()
        self.assertFalse(recovery.batch.is_active)
        self.assertTrue(other.batch.is_active)
        self.assertTrue(newer.batch.is_active)
        self.assertFalse(
            consume_recovery_code(self.user, other.batch, other.codes[0])
        )
        self.assertTrue(
            consume_recovery_code(
                self.user,
                other.batch,
                other.codes[0],
                purpose='other',
            )
        )

    def test_failure_rolls_back_and_keeps_old_batch_valid(self):
        old = self.generate(operation_id='old', count=3)

        with mock.patch(
            'two_factor.backup_codes.hash_code',
            side_effect=RuntimeError('injected failure'),
        ):
            with self.assertRaises(RuntimeError):
                self.generate(operation_id='new', count=3)

        old.batch.refresh_from_db()
        self.assertTrue(old.batch.is_active)
        self.assertFalse(
            BackupCodeBatch.objects.filter(operation_id='new').exists()
        )
        self.assertTrue(consume_recovery_code(self.user, old.batch, old.codes[0]))

    def test_failure_after_batch_creation_rolls_back(self):
        old = self.generate(operation_id='old', count=3)

        with mock.patch.object(
            RecoveryCodeDevice.objects,
            'create',
            side_effect=RuntimeError('injected device failure'),
        ):
            with self.assertRaises(RuntimeError):
                self.generate(operation_id='new', count=3)

        self.assertTrue(
            BackupCodeBatch.objects.get(pk=old.batch.pk).is_active
        )
        self.assertFalse(
            BackupCodeBatch.objects.filter(operation_id='new').exists()
        )

    def test_generation_purges_legacy_tokens_without_deleting_device(self):
        legacy_device = self.user.staticdevice_set.create(name='backup')
        legacy_device.token_set.create(token='legacy-code')

        result = self.generate(count=2)

        self.assertTrue(StaticDevice.objects.filter(pk=legacy_device.pk).exists())
        legacy_device.refresh_from_db()
        self.assertFalse(legacy_device.confirmed)
        self.assertEqual(
            0,
            StaticToken.objects.filter(device=legacy_device).count(),
        )
        self.assertFalse(consume_recovery_code(self.user, result.batch, 'legacy-code'))

    @override_settings(TWO_FACTOR_RECOVERY_CODE_COUNT=2)
    def test_generation_count_setting(self):
        result = self.generate(count=None)
        self.assertEqual(2, len(result.codes))


class RedemptionTests(RecoveryCodeTestMixin, TestCase):
    def test_consume_only_once(self):
        result = self.generate(count=2)
        code = result.codes[0]

        self.assertTrue(consume_recovery_code(self.user, result.batch, code))
        self.assertFalse(consume_recovery_code(self.user, result.batch, code))
        self.assertEqual(
            1,
            result.batch.codes.filter(consumed_at__isnull=True).count(),
        )

    def test_consume_binds_user_batch_and_purpose(self):
        result = self.generate(count=3)
        other_user = self.create_user(
            username='other@example.com',
        )
        other = generate_backup_code_batch(other_user, 'other-op', 3)

        self.assertFalse(
            consume_recovery_code(other_user, result.batch, result.codes[0])
        )
        self.assertFalse(
            consume_recovery_code(
                self.user,
                result.batch,
                result.codes[0],
                purpose='not-recovery',
            )
        )
        self.assertFalse(
            consume_recovery_code(self.user, other.batch, result.codes[0])
        )
        self.assertTrue(
            consume_recovery_code(self.user, result.batch, result.codes[0])
        )

    def test_revoked_batch_codes_fail(self):
        old = self.generate(operation_id='old', count=2)
        new = self.generate(operation_id='new', count=2)

        self.assertFalse(consume_recovery_code(self.user, old.batch, old.codes[0]))
        self.assertFalse(consume_recovery_code(self.user, new.batch, old.codes[1]))
        self.assertTrue(consume_recovery_code(self.user, new.batch, new.codes[0]))

    def test_blank_and_unknown_codes_fail(self):
        result = self.generate(count=1)
        for code in ('', '   ', 'unknown-code'):
            self.assertFalse(
                consume_recovery_code(self.user, result.batch, code)
            )


class GenerationViewTests(RecoveryCodeTestMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.url = reverse('two_factor:backup_tokens')

    def test_get_page_never_exposes_codes(self):
        result = self.generate(count=3)
        response = self.client.get(self.url)

        self.assertEqual(200, response.status_code)
        self.assertNotIn('codes', response.context)
        self.assertContains(response, 'You have 3 backup codes remaining.')
        for code in result.codes:
            self.assertNotContains(response, code)

    def test_post_requires_valid_operation_id(self):
        response = self.client.post(self.url, {})
        self.assertEqual(200, response.status_code)
        self.assertEqual(0, BackupCodeBatch.objects.filter(user=self.user).count())
        self.assertContains(response, 'This request could not be processed.')

        response = self.client.post(
            self.url,
            {'operation_id': 'tampered-operation-id'},
        )
        self.assertEqual(200, response.status_code)
        self.assertEqual(0, BackupCodeBatch.objects.filter(user=self.user).count())
        self.assertNotContains(response, 'tampered-operation-id')

    def test_operation_id_cannot_be_reused_by_another_user(self):
        response = self.client.get(self.url)
        operation_id = response.context['operation_id']

        other_user = self.create_user(
            username='other@example.com',
        )
        other_client = self.client_class()
        other_client.force_login(other_user)
        other_totp = other_user.totpdevice_set.create(
            name='default', key=random_hex()
        )
        session = other_client.session
        session[DEVICE_ID_SESSION_KEY] = other_totp.persistent_id
        session.save()

        response = other_client.post(self.url, {'operation_id': operation_id})
        self.assertEqual(200, response.status_code)
        self.assertEqual(
            0,
            BackupCodeBatch.objects.filter(user=other_user).count(),
        )

    def test_replay_does_not_rotate_or_show_codes_again(self):
        first = self.post_generation()
        self.assertEqual(200, first.status_code)
        codes = first.context['codes']
        batch_id = first.context['batch'].pk

        operation_id = first.wsgi_request.POST['operation_id']
        replay = self.client.post(self.url, {'operation_id': operation_id})

        self.assertEqual(200, replay.status_code)
        self.assertTrue(replay.context['already_generated'])
        self.assertNotIn('codes', replay.context)
        self.assertEqual(batch_id, replay.context['batch'].pk)
        self.assertTrue(
            BackupCodeBatch.objects.get(pk=batch_id).is_active
        )
        self.assertTrue(consume_recovery_code(self.user, replay.context['batch'], codes[0]))

    def test_new_operation_rotates_and_old_codes_fail(self):
        first = self.post_generation()
        old_batch = first.context['batch']
        old_codes = first.context['codes']

        second = self.post_generation()
        new_batch = second.context['batch']
        new_codes = second.context['codes']

        old_batch.refresh_from_db()
        self.assertFalse(old_batch.is_active)
        self.assertTrue(new_batch.is_active)
        self.assertFalse(consume_recovery_code(self.user, old_batch, old_codes[0]))
        self.assertTrue(consume_recovery_code(self.user, new_batch, new_codes[0]))

    def test_codes_not_in_session_or_logs(self):
        with mock.patch.object(logging.Logger, 'info') as log_info, \
                mock.patch.object(logging.Logger, 'warning') as log_warning, \
                mock.patch.object(logging.Logger, 'error') as log_error, \
                mock.patch.object(logging.Logger, 'debug') as log_debug:
            response = self.post_generation()
        codes = response.context['codes']
        log_calls = (
            log_info.call_args_list
            + log_warning.call_args_list
            + log_error.call_args_list
            + log_debug.call_args_list
        )
        message_contents = " ".join(
            str(message)
            for message in get_messages(response.wsgi_request)
        )

        session_contents = json.dumps(dict(self.client.session.items()))
        for code in codes:
            self.assertNotIn(code, session_contents)
            self.assertNotIn(code, str(log_calls))
            self.assertNotIn(code, message_contents)

    def test_profile_count_tracks_active_batch(self):
        result = self.generate(count=3)
        response = self.client.get(reverse('two_factor:profile'))
        self.assertEqual(3, response.context['backup_tokens'])

        consume_recovery_code(self.user, result.batch, result.codes[0])
        response = self.client.get(reverse('two_factor:profile'))
        self.assertEqual(2, response.context['backup_tokens'])


class LoginTests(RecoveryCodeTestMixin, TestCase):
    def test_backup_login_consumes_code_and_marks_session(self):
        result = self.generate(count=2)
        client = self.new_client()
        response = self.login_with_backup_code(result.codes[0], client=client)

        self.assertRedirects(
            response,
            reverse('two_factor:profile'),
            fetch_redirect_response=False,
        )
        self.assertEqual(
            str(self.user.pk),
            client.session.get('_auth_user_id'),
        )
        device = RecoveryCodeDevice.objects.get(user=self.user)
        self.assertEqual(
            device.persistent_id,
            client.session.get(DEVICE_ID_SESSION_KEY),
        )
        self.assertEqual(
            1,
            result.batch.codes.filter(consumed_at__isnull=False).count(),
        )
        self.assertEqual(
            1,
            result.batch.codes.filter(consumed_at__isnull=True).count(),
        )

    def test_invalid_code_uses_generic_error_and_does_not_authenticate(self):
        result = self.generate(count=1)
        client = self.new_client()
        response = self.login_with_backup_code(
            'definitely-wrong', client=client
        )

        self.assertEqual(200, response.status_code)
        self.assertEqual(
            {'__all__': ['Invalid token. Please make sure you have entered it '
                         'correctly.']},
            response.context_data['wizard']['form'].errors,
        )
        self.assertNotIn('_auth_user_id', client.session)
        self.assertEqual(
            1,
            result.batch.codes.filter(consumed_at__isnull=True).count(),
        )

    def test_revoked_and_other_user_codes_use_same_generic_error(self):
        old = self.generate(operation_id='old', count=1)
        self.generate(operation_id='new', count=1)

        response = self.login_with_backup_code(old.codes[0])
        self.assertEqual(200, response.status_code)
        self.assertEqual(
            {'__all__': ['Invalid token. Please make sure you have entered it '
                         'correctly.']},
            response.context_data['wizard']['form'].errors,
        )

        RecoveryCodeDevice.objects.get(
            user=self.user, batch__is_active=True
        ).throttle_reset()
        other_user = self.create_user(
            username='other@example.com',
        )
        other = generate_backup_code_batch(other_user, 'other-op', 1)
        response = self.login_with_backup_code(other.codes[0])
        self.assertEqual(200, response.status_code)
        self.assertEqual(
            {'__all__': ['Invalid token. Please make sure you have entered it '
                         'correctly.']},
            response.context_data['wizard']['form'].errors,
        )

    def test_backup_code_is_not_written_to_session(self):
        result = self.generate(count=1)
        client = self.new_client()
        self.login_with_backup_code('wrong-code', client=client)

        session_contents = json.dumps(dict(client.session.items()))
        self.assertNotIn('wrong-code', session_contents)

    def test_backup_step_never_falls_back_to_primary_device(self):
        # No recovery-code batch exists, but the user has a TOTP device.
        code = totp_str(self.totp_device.bin_key)
        client = self.new_client()
        response = self.login_with_backup_code(code, client=client)

        self.assertEqual(200, response.status_code)
        self.assertNotIn('_auth_user_id', client.session)
        self.assertEqual(
            {'__all__': ['Invalid token. Please make sure you have entered it '
                         'correctly.']},
            response.context_data['wizard']['form'].errors,
        )

    def test_failure_after_consumption_rolls_back_code_and_session(self):
        result = self.generate(count=1)
        client = self.new_client()
        with mock.patch(
            'two_factor.views.core.signals.user_verified.send',
            side_effect=RuntimeError('injected post-login failure'),
        ):
            with self.assertRaises(RuntimeError):
                self.login_with_backup_code(result.codes[0], client=client)

        self.assertEqual(
            1,
            result.batch.codes.filter(consumed_at__isnull=True).count(),
        )
        self.assertNotIn('_auth_user_id', client.session)
        self.assertNotIn(DEVICE_ID_SESSION_KEY, client.session)
        self.assertTrue(
            BackupCodeBatch.objects.get(pk=result.batch.pk).device.confirmed
        )


class LegacyMigrationTests(RecoveryCodeTestMixin, TestCase):
    def create_legacy_device(self, user=None, tokens=('ABCDE-FGHIJ', 'second')):
        user = user or self.user
        device = user.staticdevice_set.create(name='backup')
        for token in tokens:
            device.token_set.create(token=token)
        return device

    def test_migration_hashes_codes_and_preserves_device(self):
        device = self.create_legacy_device(tokens=('ABCDE-FGHIJ', 'second'))
        batch = migrate_legacy_tokens_for_user(self.user)

        self.assertIsNotNone(batch)
        self.assertTrue(batch.is_active)
        self.assertEqual('recovery', batch.purpose)
        self.assertEqual(2, batch.codes.count())
        self.assertTrue(StaticDevice.objects.filter(pk=device.pk).exists())
        device.refresh_from_db()
        self.assertFalse(device.confirmed)
        self.assertEqual(0, StaticToken.objects.filter(device=device).count())
        self.assertTrue(RecoveryCodeDevice.objects.filter(batch=batch).exists())
        for stored in batch.codes.all():
            self.assertEqual(64, len(stored.code_hash))
            self.assertNotIn('ABCDE-FGHIJ', stored.code_hash)
        self.assertTrue(
            consume_recovery_code(self.user, batch, 'abcde-fghij')
        )

    def test_migration_is_idempotent(self):
        self.create_legacy_device(tokens=('one', 'two'))
        first = migrate_legacy_tokens_for_user(self.user)
        second = migrate_legacy_tokens_for_user(self.user)

        self.assertEqual(first.pk, second.pk)
        self.assertEqual(2, second.codes.count())
        self.assertEqual(
            1,
            BackupCodeBatch.objects.filter(
                user=self.user, is_active=True
            ).count(),
        )

    def test_active_batch_supersedes_and_removes_legacy_tokens(self):
        batch = self.generate(count=2).batch
        device = self.create_legacy_device(tokens=('left-over',))

        result = migrate_legacy_tokens_for_user(self.user)

        self.assertEqual(batch.pk, result.pk)
        self.assertTrue(StaticDevice.objects.filter(pk=device.pk).exists())
        device.refresh_from_db()
        self.assertFalse(device.confirmed)
        self.assertEqual(0, StaticToken.objects.filter(device=device).count())

    def test_retired_legacy_batch_does_not_block_new_migration(self):
        device = self.create_legacy_device(tokens=('first',))
        first = migrate_legacy_tokens_for_user(self.user)
        first.is_active = None
        first.revoked_at = timezone.now()
        first.save(update_fields=['is_active', 'revoked_at'])
        device.token_set.create(token='second')

        second = migrate_legacy_tokens_for_user(self.user)

        self.assertNotEqual(first.pk, second.pk)
        self.assertTrue(second.is_active)
        self.assertEqual(0, StaticToken.objects.filter(device=device).count())
        self.assertTrue(
            consume_recovery_code(self.user, second, 'second')
        )

    def test_migration_failure_rolls_back_and_keeps_tokens(self):
        device = self.create_legacy_device(tokens=('valid', ''))

        with self.assertRaises(LegacyMigrationError):
            migrate_legacy_tokens_for_user(self.user)

        self.assertFalse(
            BackupCodeBatch.objects.filter(user=self.user).exists()
        )
        self.assertFalse(
            RecoveryCodeDevice.objects.filter(user=self.user).exists()
        )
        self.assertTrue(StaticDevice.objects.filter(pk=device.pk).exists())
        self.assertEqual(2, StaticToken.objects.filter(device=device).count())

    def test_bulk_migration_reports_failures_and_continues(self):
        good_user = self.user
        good_device = self.create_legacy_device(
            user=good_user, tokens=('good-code',)
        )
        bad_user = self.create_user(
            username='bad@example.com',
        )
        bad_device = self.create_legacy_device(user=bad_user, tokens=('',))

        report = migrate_legacy_backup_codes(continue_on_error=True)

        self.assertEqual(1, report.migrated_users)
        self.assertEqual(1, report.migrated_tokens)
        self.assertEqual(1, len(report.failed))
        self.assertEqual(bad_user.pk, report.failed[0][0])
        self.assertEqual(0, StaticToken.objects.filter(device=good_device).count())
        self.assertEqual(1, StaticToken.objects.filter(device=bad_device).count())
        self.assertTrue(
            BackupCodeBatch.objects.filter(user=good_user, is_active=True).exists()
        )
        self.assertFalse(
            BackupCodeBatch.objects.filter(user=bad_user).exists()
        )

    def test_bulk_migration_fail_fast_rolls_back_all(self):
        good_user = self.user
        good_device = self.create_legacy_device(
            user=good_user, tokens=('good-code',)
        )
        bad_user = self.create_user(
            username='bad@example.com',
        )
        bad_device = self.create_legacy_device(user=bad_user, tokens=('',))

        with self.assertRaises(LegacyMigrationError):
            migrate_legacy_backup_codes(continue_on_error=False)

        self.assertFalse(BackupCodeBatch.objects.filter(user=good_user).exists())
        self.assertFalse(BackupCodeBatch.objects.filter(user=bad_user).exists())
        self.assertEqual(1, StaticToken.objects.filter(device=good_device).count())
        self.assertEqual(1, StaticToken.objects.filter(device=bad_device).count())

    def test_data_migration_function_success_and_failure_output(self):
        migration = import_module(
            'two_factor.migrations.0010_migrate_legacy_backup_codes'
        )
        schema_editor = SimpleNamespace(connection=connection)
        self.create_legacy_device(tokens=('migrate-me',))

        output = io.StringIO()
        with redirect_stdout(output):
            migration.migrate_legacy_backup_codes(django_apps, schema_editor)

        self.assertIn('1 user(s)', output.getvalue())
        self.assertTrue(
            BackupCodeBatch.objects.filter(user=self.user, is_active=True).exists()
        )

        bad_user = self.create_user(
            username='bad@example.com',
        )
        self.create_legacy_device(user=bad_user, tokens=('',))
        output = io.StringIO()
        with redirect_stdout(output):
            migration.migrate_legacy_backup_codes(django_apps, schema_editor)

        self.assertIn('failed', output.getvalue())
        self.assertFalse(BackupCodeBatch.objects.filter(user=bad_user).exists())

    def test_management_command_success_and_failure(self):
        device = self.create_legacy_device(tokens=('command-code',))
        out = io.StringIO()
        err = io.StringIO()
        call_command('migrate_backup_codes', stdout=out, stderr=err)

        self.assertIn('Migrated 1 user(s)', out.getvalue())
        self.assertEqual(0, StaticToken.objects.filter(device=device).count())
        self.assertTrue(
            BackupCodeBatch.objects.filter(user=self.user, is_active=True).exists()
        )

        bad_user = self.create_user(
            username='bad@example.com',
        )
        self.create_legacy_device(user=bad_user, tokens=('',))
        err = io.StringIO()
        with self.assertRaises(CommandError):
            call_command(
                'migrate_backup_codes',
                '--fail-fast',
                stdout=io.StringIO(),
                stderr=err,
            )

    def test_management_command_reports_failures_and_exits_nonzero(self):
        bad_user = self.create_user(username='bad@example.com')
        self.create_legacy_device(user=bad_user, tokens=('',))
        out = io.StringIO()
        err = io.StringIO()

        with self.assertRaises(CommandError):
            call_command('migrate_backup_codes', stdout=out, stderr=err)

        self.assertIn('1 user(s) failed', out.getvalue())
        self.assertIn(f'user {bad_user.pk}', err.getvalue())

    @override_settings(TWO_FACTOR_RECOVERY_CODE_LEGACY_FALLBACK=True)
    def test_legacy_fallback_keeps_user_working_after_migration_failure(self):
        device = self.create_legacy_device(tokens=('valid-legacy', ''))
        response = self.login_with_backup_code('valid-legacy')

        self.assertRedirects(
            response,
            reverse('two_factor:profile'),
            fetch_redirect_response=False,
        )
        self.assertTrue(StaticDevice.objects.filter(pk=device.pk).exists())
        device.refresh_from_db()
        self.assertTrue(device.confirmed)
        self.assertEqual(1, StaticToken.objects.filter(device=device).count())

    @override_settings(TWO_FACTOR_RECOVERY_CODE_LEGACY_FALLBACK=False)
    def test_legacy_fallback_can_be_disabled(self):
        device = self.create_legacy_device(tokens=('valid-legacy', ''))
        client = self.new_client()
        response = self.login_with_backup_code('valid-legacy', client=client)

        self.assertEqual(200, response.status_code)
        self.assertNotIn('_auth_user_id', client.session)
        device.refresh_from_db()
        self.assertTrue(device.confirmed)
        self.assertEqual(2, StaticToken.objects.filter(device=device).count())
