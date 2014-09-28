# RLabs Secure Access API - Unit and Integration Tests
import sys, logging, json
from django.test import Client, TestCase

import guru.apisettings as gapicodes
import guru.auth as guru_auth

from guru.helpers import create_testuser, create_token

from .models import ApiAccess


class SecureApiTestCase(TestCase):
	'''	Base test case which can be used for testing Guru Labs secure API components
	'''

	def setUp(self):
		'''	Setup data and state of application to test secure access decorators
			1. Setup dummy users: 1 privileged, 1 unprivileged
			2. Setup secure API access bindings (access id/secret key pairs) for dummy users
		'''
		# Create privileged user
		self.user1_username = 'guru_admin'
		self.user1, self.user1_password = create_testuser(
			self.user1_username, staff=True, suser=True)

		# Create unprivileged user
		self.user2_username = 'guru_student'
		self.user2, self.user2_password = create_testuser(
			self.user2_username, lname='Student')

		# Add secure access credentials
		self.access1 = ApiAccess.objects.create(
			user=self.user1, access_id=create_token(50), secret_key=create_token(50))
		self.access2 = ApiAccess.objects.create(
			user=self.user2, access_id=create_token(50), secret_key=create_token(50))


class GuruAuthSignatureTests(SecureApiTestCase):
	'''	Test API request access decorator and authorization components
	'''

	def test_GuruAuth_signature_missing_components(self):
		'''	Test the capability of the Guru Auth package to detect if components of a signature are missing
		'''
		self.assertRaises(guru_auth.SignatureMissing, guru_auth.check_signature, self.access1.secret_key, {})

	def test_GuruAuth_signature_generation(self):
		''' Test the capability of the Guru Auth package to generate a signature and verify that 
			signature after the data has been serialized.
		'''
		# Generate data structure and signature
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_secure = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict)
		testdict_str = json.dumps(testdict_secure, sort_keys=True)
		# Verify signature from serialized data
		self.assertEqual(guru_auth.check_signature(self.access1.secret_key, json.loads(testdict_str)), True)

	def test_GuruAuth_signature_tampering(self):
		'''	Test the capability of the GuruAuth package to detect data tampering after a signature
			has been generated. Procedure:
			1. Create a data structure
			2. Generate a signature for the data structure, verify the signature
			3. Modify one of the keys in the data structure, verify the signature a second time
		'''
		# Generate data structure and signature
		testdict = dict((create_token(10), create_token(25)) for i in  range(0, 3))
		testdict_secure = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict)
		testdict_secure_str = json.dumps(testdict_secure, sort_keys=True)
		# Check data structure data
		self.assertEqual(guru_auth.check_signature(self.access1.secret_key, 
			json.loads(testdict_secure_str)), True)
		# Tamper with data structure, attempt to verify signature a second time
		testdict_secure[testdict.keys()[0]] = create_token(25)
		testdict_modified_str = json.dumps(testdict_secure, sort_keys=True)
		self.assertEqual(guru_auth.check_signature(self.access1.secret_key, 
			json.loads(testdict_modified_str)), False)