import html
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone as datetime_timezone
from unittest import mock, skipUnless

from django.db import connection, connections
from django.test import Client, TransactionTestCase
from django.urls import reverse
from django_otp import DEVICE_ID_SESSION_KEY

from two_factor.backup_codes import (
    consume_recovery_code, create_generation_operation_id,
    generate_backup_code_batch, hash_code,
)
from two_factor.models import BackupCode, BackupCodeBatch

from .utils import UserMixin

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime_timezone.utc)
GENERIC_ERROR = (
    "Invalid token. Please make sure you have entered it correctly."
)
CONCURRENCY_AVAILABLE = not (
    connection.vendor == "sqlite" and connection.is_in_memory_db()
)

OPERATION_ID_RE = re.compile(r'name="operation_id" value="([^"]+)"')
CODE_RE = re.compile(r"<li><code>([^<]+)</code></li>")


def _parse_operation_id(content):
    match = OPERATION_ID_RE.search(content)
    return match.group(1) if match else None


def _parse_codes(content):
    return [html.unescape(code) for code in CODE_RE.findall(content)]


def _verified_client(user, device):
    client = Client()
    client.force_login(user)
    session = client.session
    session[DEVICE_ID_SESSION_KEY] = device.persistent_id
    session.save()
    return client


def _generation_worker(user, device, operation_id, barrier, results):
    try:
        client = _verified_client(user, device)
        if operation_id is None:
            response = client.get(reverse("two_factor:backup_tokens"))
            operation_id = _parse_operation_id(response.content.decode())
        barrier.wait(timeout=30)
        response = client.post(
            reverse("two_factor:backup_tokens"),
            {"operation_id": operation_id},
        )
        content = response.content.decode()
        results.append({
            "status": response.status_code,
            "operation_id": operation_id,
            "codes": _parse_codes(content),
            "content": content,
        })
    except Exception as exc:  # pragma: no cover - surfaced by the test
        results.append(exc)
    finally:
        connections.close_all()


def _redemption_worker(user, code, barrier, results):
    try:
        client = Client()
        login_url = reverse("two_factor:login")
        client.post(login_url, {
            "auth-username": user.get_username(),
            "auth-password": "secret",
            "login_view-current_step": "auth",
        })
        client.post(login_url, {"wizard_goto_step": "backup"})
        barrier.wait(timeout=30)
        response = client.post(login_url, {
            "backup-otp_token": code,
            "login_view-current_step": "backup",
        })
        results.append({
            "status": response.status_code,
            "content": response.content.decode(),
            "auth_user_id": client.session.get("_auth_user_id"),
            "device_id": client.session.get(DEVICE_ID_SESSION_KEY),
        })
    except Exception as exc:  # pragma: no cover - surfaced by the test
        results.append(exc)
    finally:
        connections.close_all()


@skipUnless(
    CONCURRENCY_AVAILABLE,
    "Concurrency tests require a shared/file database. Run with "
    "--settings=tests.settings_concurrency.",
)
class ConcurrentRecoveryCodeTests(UserMixin, TransactionTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.create_user()
        self.totp_device = self.enable_otp(self.user)

    def run_two(self, target, *args):
        barrier = threading.Barrier(2)
        results = []
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(target, *args, barrier, results)
                for _ in range(2)
            ]
            for future in futures:
                future.result()
        for result in results:
            if isinstance(result, Exception):
                raise result
        return results

    def batch_for_code(self, code):
        for batch in BackupCodeBatch.objects.filter(user=self.user):
            digest = hash_code(batch.batch_id, batch.purpose, code)
            if batch.codes.filter(code_hash=digest).exists():
                return batch
        self.fail(f"Code {code!r} does not belong to any batch")

    def test_concurrent_generation_distinct_operations(self):
        with mock.patch(
            "django.utils.timezone.now",
            return_value=FIXED_NOW,
        ), mock.patch(
            "time.time",
            return_value=FIXED_NOW.timestamp(),
        ):
            results = self.run_two(
                _generation_worker,
                self.user,
                self.totp_device,
                None,
            )

        self.assertEqual(2, len(results))
        self.assertTrue(all(result["status"] == 200 for result in results))
        self.assertEqual(
            2,
            len({result["operation_id"] for result in results}),
        )
        self.assertTrue(all(result["codes"] for result in results))

        active = BackupCodeBatch.objects.get(user=self.user, is_active=True)
        self.assertEqual(FIXED_NOW, active.created_at)
        self.assertEqual(
            1,
            BackupCodeBatch.objects.filter(
                user=self.user, is_active=True
            ).count(),
        )

        batches = {
            result["operation_id"]: self.batch_for_code(result["codes"][0])
            for result in results
        }
        self.assertEqual(2, len({batch.pk for batch in batches.values()}))
        self.assertIn(active.pk, {batch.pk for batch in batches.values()})

        revoked = next(
            batch for batch in batches.values() if batch.pk != active.pk
        )
        revoked.refresh_from_db()
        self.assertFalse(revoked.is_active)

        revoked_result = next(
            result
            for result in results
            if batches[result["operation_id"]].pk == revoked.pk
        )
        active_result = next(
            result
            for result in results
            if batches[result["operation_id"]].pk == active.pk
        )
        self.assertFalse(
            consume_recovery_code(
                self.user, revoked, revoked_result["codes"][0]
            )
        )
        self.assertTrue(
            consume_recovery_code(
                self.user, active, active_result["codes"][0]
            )
        )

    def test_concurrent_generation_same_operation_is_idempotent(self):
        operation_id = create_generation_operation_id(self.user)
        with mock.patch(
            "django.utils.timezone.now",
            return_value=FIXED_NOW,
        ), mock.patch(
            "time.time",
            return_value=FIXED_NOW.timestamp(),
        ):
            results = self.run_two(
                _generation_worker,
                self.user,
                self.totp_device,
                operation_id,
            )

        self.assertEqual(2, len(results))
        self.assertEqual(
            1,
            BackupCodeBatch.objects.filter(user=self.user).count(),
        )
        batch = BackupCodeBatch.objects.get(user=self.user)
        self.assertTrue(batch.is_active)

        generated = [result for result in results if result["codes"]]
        replayed = [result for result in results if not result["codes"]]
        self.assertEqual(1, len(generated))
        self.assertEqual(1, len(replayed))
        self.assertIn("already completed", replayed[0]["content"])
        self.assertTrue(
            consume_recovery_code(
                self.user, batch, generated[0]["codes"][0]
            )
        )

    def test_concurrent_redemption_only_one_succeeds(self):
        result = generate_backup_code_batch(self.user, "redemption-op", 2)
        code = result.codes[0]

        with mock.patch(
            "django.utils.timezone.now",
            return_value=FIXED_NOW,
        ), mock.patch(
            "time.time",
            return_value=FIXED_NOW.timestamp(),
        ):
            results = self.run_two(
                _redemption_worker,
                self.user,
                code,
            )

        self.assertEqual(2, len(results))
        successes = [result for result in results if result["status"] == 302]
        failures = [result for result in results if result["status"] == 200]
        self.assertEqual(1, len(successes))
        self.assertEqual(1, len(failures))
        self.assertEqual(str(self.user.pk), successes[0]["auth_user_id"])
        self.assertIsNotNone(successes[0]["device_id"])
        self.assertIsNone(failures[0]["auth_user_id"])
        self.assertIn(GENERIC_ERROR, failures[0]["content"])
        self.assertEqual(
            1,
            BackupCode.objects.filter(
                batch=result.batch, consumed_at__isnull=False
            ).count(),
        )
