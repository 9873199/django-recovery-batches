"""Real Django views, focusing on a stale-tab direct backup-step submission."""
from unittest import mock
from django.test import TestCase
from django.urls import reverse
from tests.test_recovery_codes import RecoveryCodeTestMixin
from two_factor.backup_codes import consume_recovery_code

class Contract(RecoveryCodeTestMixin,TestCase):
 def prime_auth(self,client):
  response=client.post(reverse('two_factor:login'),{'auth-username':self.user.get_username(),'auth-password':'secret','login_view-current_step':'auth'})
  self.assertEqual(response.status_code,200)
  self.assertEqual(response.context_data['wizard']['steps'].current,'token')
 def submit_backup_direct(self,client,code):
  return client.post(reverse('two_factor:login'),{'backup-otp_token':code,'login_view-current_step':'backup'})
 def test_direct_backup_submission_can_authenticate(self):
  batch=self.generate(count=1);client=self.new_client();self.prime_auth(client)
  response=self.submit_backup_direct(client,batch.codes[0]);self.assertEqual(response.status_code,302)
  self.assertIn('_auth_user_id',client.session);self.assertEqual(batch.batch.codes.filter(consumed_at__isnull=True).count(),0)
 def test_stale_step_failure_rolls_back_consumption(self):
  batch=self.generate(count=1);client=self.new_client();self.prime_auth(client)
  with mock.patch('two_factor.views.core.signals.user_verified.send',side_effect=RuntimeError('independent post-login failure')):
   with self.assertRaises(RuntimeError):self.submit_backup_direct(client,batch.codes[0])
  remaining=batch.batch.codes.filter(consumed_at__isnull=True).count()
  print('direct backup POST after failure: unused codes=',remaining,'authenticated session=',('_auth_user_id' in client.session),flush=True)
  self.assertEqual(remaining,1);self.assertNotIn('_auth_user_id',client.session)
 def test_explicit_step_failure_rolls_back_consumption(self):
  batch=self.generate(count=1);client=self.new_client()
  with mock.patch('two_factor.views.core.signals.user_verified.send',side_effect=RuntimeError('independent post-login failure')):
   with self.assertRaises(RuntimeError):self.login_with_backup_code(batch.codes[0],client=client)
  self.assertEqual(batch.batch.codes.filter(consumed_at__isnull=True).count(),1);self.assertNotIn('_auth_user_id',client.session)
 def test_replayed_generation_does_not_invalidate_code(self):
  first=self.generate(operation_id='independent-same',count=1);second=self.generate(operation_id='independent-same',count=1)
  self.assertFalse(second.created);self.assertIsNone(second.codes);self.assertEqual(first.batch.pk,second.batch.pk)
  self.assertTrue(consume_recovery_code(self.user,first.batch,first.codes[0]))
 def test_code_cannot_cross_user_or_purpose(self):
  first=self.generate(count=1);other=self.create_user(username='different@example.com')
  self.assertFalse(consume_recovery_code(other,first.batch,first.codes[0]));self.assertFalse(consume_recovery_code(self.user,first.batch,first.codes[0],purpose='other'))
  self.assertTrue(consume_recovery_code(self.user,first.batch,first.codes[0]))
