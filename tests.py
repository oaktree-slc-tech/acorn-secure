# RLabs Secure Access API - Unit and Integration Tests
import sys, logging, json
import mock
from guru import unittest

from django.http import HttpRequest
from django.test import TestCase, RequestFactory

from django.contrib.auth.models import AnonymousUser

import guru.apisettings as gapicodes
import guru.auth as guru_auth

from guru.helpers import create_testuser, create_token

from .models import ApiAccess
from .helpers import api_request


class SecureApiTestCase(TestCase):
	'''	Base test case which can be used for testing Guru Labs secure API components
	'''

	def setUp(self):
		'''	Setup data and state of application to test secure access decorators
			1. Setup dummy users: 1 privileged, 1 unprivileged
			2. Setup secure API access bindings (access id/secret key pairs) for dummy users
		'''
		# Create a request factory
		self.requestfactory = RequestFactory()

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
	'''	Test Guru Auth core components: signature generation and checking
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


class ApiRequestDecoratorAccessTests(SecureApiTestCase):
	'''	Test api_request view decorator
	'''

	def test_ApiRequest_incorrect_user_permissions(self):
		''' Test api_request user permission checking. The user attempting to access the view lacks
			the required permissions. Expected result: permission denied, 403
		'''
		# Create mock object and set required attributes
		mview = mock.Mock()
		mview.__name__ = create_token(15)
		apiview = api_request(lambda user, request: False)(mview)
		# Create a request for the view using an anonymous user
		vrequest = self.requestfactory.get('/api/view')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		# Verify that the user was not able to access the view
		self.assertEqual(response.status_code, 403)

	def test_ApiRequest_nonexistant_user(self):
		'''	Test api_request permission checking. User attempts to access a view using an AccessId and
			secret key which do not exist. Expected result: permission denied.
		'''
		raise unittest.SkipTest('Implement non-existant user test')

	def test_ApiRequest_body_signature_incorrect_secretkey(self):
		'''	Test api_request signature checking: The user attempting to access the view provides a valid
			access ID but the wrong secret key. The signature generated does not match the one provided.
		'''
		raise unittest.SkipTest('Implement wrong secret key test')

	def test_ApiRequest_body_signature_data_tampering(self):
		'''	Test api_request signature checking. The user provides a correct access ID and the correct secret
			key associated with the account. One of the data properties is modified before being handed off
			to the view. Ensure that the change is detected. Expected results: permission denied.
		'''
		raise unittest.SkipTest('Implement data tampering test')

	def test_ApiRequest_body_signature_allow_access(self):
		'''	Test api_request signature checking. The user provides a correct access ID and the
			correct secret key associated with the account.
		'''
		raise unittest.SkipTest('Implement body signature access test')