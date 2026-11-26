from django.test import TestCase
from django.urls import reverse

from .utils import UserMixin


class BackupTokensTest(UserMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.user = self.create_user()
        self.enable_otp()
        self.login_user()

    def test_empty(self):
        response = self.client.get(reverse('two_factor:backup_tokens'))
        self.assertContains(response, 'You don\'t have any backup codes yet.')

    def test_generate(self):
        url = reverse('two_factor:backup_tokens')

        response = self.client.get(url)
        operation_id = response.context['operation_id']

        response = self.client.post(url, {'operation_id': operation_id})
        self.assertEqual(response.status_code, 200)
        first_codes = response.context['codes']
        self.assertEqual(10, len(first_codes))
        batch = response.context['batch']
        self.assertTrue(batch.is_active)

        response = self.client.get(url)
        self.assertNotContains(response, 'You don\'t have any backup codes '
                                         'yet.')
        self.assertContains(response, 'You have 10 backup codes remaining.')
        for code in first_codes:
            # Raw codes are only available in the generation response.
            self.assertNotContains(response, code)

        # Replaying the same operation is idempotent and does not rotate.
        response = self.client.post(url, {'operation_id': operation_id})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('codes', response.context)
        self.assertEqual(
            batch.pk,
            response.context['batch'].pk,
        )
        self.assertEqual(
            1,
            self.user.backup_code_batches.filter(is_active=True).count(),
        )

        # A new operation intentionally rotates the batch.
        response = self.client.get(url)
        new_operation_id = response.context['operation_id']
        response = self.client.post(url, {'operation_id': new_operation_id})
        self.assertEqual(response.status_code, 200)
        second_codes = response.context['codes']
        self.assertNotEqual(set(first_codes), set(second_codes))
        response = self.client.get(url)
        for code in second_codes:
            self.assertNotContains(response, code)
