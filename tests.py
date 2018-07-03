# RLabs Secure Access API - Unit and Integration Tests
import sys, logging, json, six, copy

if sys.version_info.major == 2: import mock
else: from unittest import mock

from guru import unittest

from django.http import HttpRequest, HttpResponse
from django.test import TestCase, RequestFactory

from django.contrib.auth.models import AnonymousUser
from django.db.models import signals

import guru.apisettings as gapicodes
import guru.auth as guru_auth
from guru.errors import ConfigurationError
from guru.test import GuruBaseTestCase, mute_signals, attach_request_factory_headers, \
	AttachRequestFactoryHeadersMixin

from guru.helpers import create_token, encode_request_META_keyname
from guru.helpers.user import create_testuser
from guru.helpers.utils.urls import merge_url_querystring

from . import apisettings as sapicodes
from .models import ApiAccess, ApiAccessToken
from .helpers import api_request



class SecureApiTestCase(GuruBaseTestCase):
	'''	Base test case which can be used for testing Guru Labs secure API components
	'''

	@mute_signals(signals.pre_save, signals.post_save)
	def setUp(self):
		'''	Setup data and state of application to test secure access decorators
			1. Setup dummy users: 1 privileged, 1 unprivileged
			2. Setup secure API access bindings (access id/secret key pairs) for dummy users
		'''
		super(SecureApiTestCase, self).setUp()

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

	def test_GuruAuth_signature_type_checkig(self):
		'''	Check that GuruAuth packge helper methods raise appropriate errors
		'''
		self.assertRaises(TypeError, guru_auth.create_signature, 
			self.access1.access_id, self.access1.secret_key, 
			{}, create_token(15))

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
		testdict_secure[tuple(six.iterkeys(testdict))[0]] = create_token(25)
		testdict_modified_str = json.dumps(testdict_secure, sort_keys=True)
		self.assertEqual(guru_auth.check_signature(self.access1.secret_key, 
			json.loads(testdict_modified_str)), False)

	def test_GuruAuth_GET_urlsig_valid(self):
		'''	Test the capability of the GuruAuth package to create a URL signature
			and verify the signature it just created
		'''
		# Check that the signature method is able to verify valid signature
		testsig = guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view')
		self.assertEqual(True, guru_auth.check_signed_url(self.access1.secret_key, testsig))

	def test_GuruAuth_GET_urlsig_invalid(self):
		'''	Test the capability of the GuruAuth package to reject a bogus URL signature
		'''
		testsig = guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view')
		self.assertEqual(False, guru_auth.check_signed_url(create_token(50), testsig))

	def test_GuruAuth_GET_urlsig_check_missing_components(self):
		''' Ensure that the check_signed_url raises the correct errors when missing components
		'''
		self.assertRaises(guru_auth.SignatureMissing, guru_auth.check_signed_url, 
			self.access1.secret_key, '/%r/' % create_token(50))

	def test_GuruAuth_GET_urlsig_expired(self):
		''' Test the capability of the GuruAuth package to reject an expired URL signature
		'''
		testsig = guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view', expires=-15)
		self.assertRaises(guru_auth.ExpiredSignature, guru_auth.check_signed_url, self.access1.secret_key, testsig)


class ApiRequestDecoratorAccessTests(SecureApiTestCase, AttachRequestFactoryHeadersMixin):
	'''	Test api_request view decorator
	'''

	def test_ApiRequest_incorrect_user_permissions(self):
		''' Test api_request user permission checking. The user attempting to access the view lacks
			the required permissions. Expected result: permission denied, 403
		'''
		# Create mock object and set required attributes
		mview = mock.Mock(__name__=create_token(15))
		apiview = api_request(lambda user, request, args, kwargs: False)(mview)	# Protected view, never allow access
		
		# Create a request for the view using an anonymous user
		vrequest = self.requestfactory.get('/api/view')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		
		# Verify that the user was not able to access the view (no credentials attached, 401)
		self.assertEqual(response.status_code, 401)

	def test_ApiRequest_nonexistant_user_GET(self):
		'''	Test api_request permission checking. User attempts to access a view using an AccessId and
			secret key which do not exist via a GET signed URL. Expected result: permission denied.
		'''
		mview = mock.Mock(__name__=create_token(15))
		apiview = api_request(lambda user, request, args, kwargs: True)(mview)	# Protected view, always allow access
		
		# Create a request for the view using an anonymous user
		vrequest = self.requestfactory.get(
			guru_auth.create_signed_url(create_token(25), create_token(50), '/api/view'))
		vrequest.user = AnonymousUser()
		
		# Verify that the user was not able to access the view
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 401)

	def test_ApiRequest_valid_user_GET(self):
		'''	Test api_request permission checking. User with permission attempts to access a view using
			a valid access ID and secret key via a GET signed URL. Expected result: view access verified
			via mock object.
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: True)(mview)	# Protected view, always allow access
		
		# Create a request for the view using an anonymous user and URL signature
		vrequest = self.requestfactory.get(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'))
		vrequest.user = AnonymousUser()
		
		# Verify that the user was able to access the view
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)

	def test_ApiRequest_user_permission_checking_GET(self):
		'''	Test api_request permission checking and user checking. Set of users, one with permission and
			one without attempt to access a view via a GET signed URL using valid credentials. Expected result:
			view access verified for one, denied for the other
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Request for view from the super user
		vrequest = self.requestfactory.get(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'))
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Request for view from unprivileged user
		vrequest2 = self.requestfactory.get(
			guru_auth.create_signed_url(self.access2.access_id, self.access2.secret_key, '/api/view'))
		vrequest2.user = AnonymousUser()
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 403)

	def test_ApiRequest_body_signature_incorrect_secretkey(self):
		'''	Test api_request signature checking: The user attempting to access the view provides a valid
			access ID but the wrong secret key. The signature generated does not match the one provided.
			Expected result: permission denied (403)
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_secure = guru_auth.create_signature(self.access1.access_id, create_token(25), testdict)
		
		# Generate request for view from user with access, but using the wrong secret key
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 403)

	def test_ApiRequest_body_signature_data_tampering(self):
		'''	Test api_request signature checking. The user provides a correct access ID and the correct secret
			key associated with the account. Without modifying data, ensure that the api_request wrapper correctly
			authenticates request. One of the data properties is then modified and submitted to the view. 
			Ensure that the change is detected. Expected results: first request, allow (200); second request,
			permission denied (403).
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_secure = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict)
		
		# Generate untampered request and submit to view, verify that decorator allows access to resource
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Tamper with signed data, resubmit to view. Verify that decorator detects modified data and denies access.
		testdict_secure[tuple(six.iterkeys(testdict))[0]] = create_token(25)
		vrequest2 = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure, sort_keys=True), content_type='application/json')
		vrequest2.user = AnonymousUser()
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 403)

	def test_ApiRequest_body_signature_allow_access(self):
		'''	Test api_request signature checking via a body signature. The user provides a correct access ID and the
			correct secret key associated with the account. Expected permission: resource access allowed for both PUT
			and POST requests.
	'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_secure = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict)
		
		# Generate request, ensure that decorator allows access to the view using a POST method
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Generate request, ensure that decorator allows access to the view using a PUT method
		vrequest2 = self.requestfactory.put(
			'/api/view', data=json.dumps(testdict_secure, sort_keys=True))
		vrequest2.user = AnonymousUser()
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 200)
		self.assertEqual(response2.content, mview.return_value.content)

	def test_ApiRequest_body_signature_user_permission_checking(self):
		'''	Test api_request permission checking when used with a body signature. Two users are checked and both
			users provide a valid access ID and secret key combination. Expected results: resource access allowed
			for the first user, with correct access permissions, but denied for the second user.
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_secure1 = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict)
		
		# Generate request for user 1, ensure that decorator allows access
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure1, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Generate request for user 2, ensure that decorator denies access
		testdict_secure2 = guru_auth.create_signature(self.access2.access_id, self.access2.secret_key, testdict)
		vrequest2 = self.requestfactory.post(
			'/api/view', json.dumps(testdict_secure2, sort_keys=True), content_type='application/json')
		vrequest2.user = AnonymousUser()
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 403)

	def test_ApiRequest_header_signature_incorrect_secretkey(self):
		'''	Test api_request signature checking (via a header signature): The user attempting to 
			access the view provides a valid access ID but the wrong secret key (via a header signature).
			The signature generated does not match the one provided. Expected result: permission denied (403)
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data and signature
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		sig = guru_auth.create_signature(self.access1.access_id, create_token(50), testdict, sigdata_only=True)
		
		# Generate request for user, ensure that decorator denies access
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest, sig)
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 403)

	def test_ApiRequest_header_signature_data_tampering(self):
		'''	Test api_request signature checking (via a header signature): The user provides a correct access ID and
			the correct secret key associated with the account. Without modifying data, ensure that the api_request
			wrapper correctly authenticates request. One of the data properties is then modified and submitted to the view.
			Ensure that the change is detected. Expected results: first request, allow (200); second request,
			permission denied (403).
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data and signature
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		sig = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict, sigdata_only=True)
		
		# Generate request for user, ensure decorator allows access on first request
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest, sig)
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Tamper with data, ensure decorator denies access on second request
		testdict[tuple(six.iterkeys(testdict))[0]] = create_token(25)
		vrequest2 = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest2.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest2, sig)
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 403)

	def test_ApiRequest_header_signature_allow_access(self):
		'''	Test api_request signature checking via a header signature. The user provies a correct access ID and the 
			correct secret key associated with the account. Expected permission: resource access allowed for both PUT
			and POST requests.
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		sig = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict, sigdata_only=True)
		
		# Generate request for user, ensure decorator allows access for POST requests
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest, sig)
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Generate request for user, ensure decorator allows access for PUT requests
		vrequest2 = self.requestfactory.put(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest2.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest2, sig)
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 200)
		self.assertEqual(response2.content, mview.return_value.content)

	def test_ApiRequest_header_signature_user_permission_checking(self):
		'''	Test api_request signature checking via a header signature. The access for two users are checked.
			Both users provide a valid access ID and secret key combination. Expected results: resource access
			allowd for the first user, with correct access permissions, but denied for the second user.
		'''	
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.is_superuser)(mview)
		
		# Create test data
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		sig1 = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict, sigdata_only=True)
		
		# Generate request for user 1, ensure that decorator allows access
		vrequest = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest, sig1)
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)
		
		# Generate request for user 2, ensure that the decorator denies access
		sig2 = guru_auth.create_signature(self.access2.access_id, self.access2.secret_key, testdict, sigdata_only=True)
		vrequest2 = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest2.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest2, sig2)
		response2 = apiview(vrequest2)
		self.assertEqual(response2.status_code, 403)

	def test_ApiRequest_url_signature_DELETE(self):
		'''	Test api_request signature checking via a URL query string for a DELETE request.
		'''
		# Create view which supports signature authentication for DELETE requests
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: True,
			allowed_http_methods_url_signature=('DELETE',))(mview)
		
		# Create a signed request for the view using an anonymous user and URL signature for DELETE
		vrequest = self.requestfactory.delete(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view', method='DELETE'))
		vrequest.user = AnonymousUser()
		
		# Verify that the user was able to access the view
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 200)
		self.assertEqual(response.content, mview.return_value.content)

	def test_ApiRequest_url_signature_DELETE_deny_GET(self):
		'''	Test api_request signature checking via a URL query string. The view is configured to only
			allow DELETE URL signatures, which should block GET requests.
		'''
		# Create view which supports signature authentication for DELETE requests
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: True,
			allowed_http_methods_url_signature=('DELETE',))(mview)
		
		# Ensure that requests for GET are denied when GET is not included in the allowed method list
		vrequest = self.requestfactory.get(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'))
		vrequest.user = AnonymousUser()
		response = apiview(vrequest)
		self.assertEqual(response.status_code, 401)
		self.assertNotEqual(response.content, mview.return_value.content)


class ApiRequestDecoratorAccessTokenTests(SecureApiTestCase, AttachRequestFactoryHeadersMixin):
	'''	Test api_request decorator access token options
	'''
	def setUp(self):
		'''	Setup data and state of application to test secure access decorators
			1. Setup access tokens for dummy users
		'''
		super(ApiRequestDecoratorAccessTokenTests, self).setUp()

		# Create access tokens: access1_token (privileged user) and access2_token (unprivileged user)
		self.access1_token = ApiAccessToken.objects.create(user=self.user1, token=create_token(50))
		self.access2_token = ApiAccessToken.objects.create(user=self.user2, token=create_token(50))

	def test_ApiRequest_multiple_access_credentials_GET_POST(self):
		'''	Test api_request permission checking. Request with two types of credentials should
			trigger a bad request (400).
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: True,
			allowed_http_methods_url_signature=('GET',),
			allowed_http_methods_data_signature=('POST', 'PUT'),
			allowed_http_methods_token_access=('GET', 'POST'),
			apiaccess_token_model=ApiAccessToken,
			queryparam_accesstoken=sapicodes.API_ACCESS_TOKEN_QUERY_PARAM,
			request_header_accesstoken='token',
			request_body_accesstoken='token')(mview)
		
		# Create a test structure for testing data signature logic
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		sig = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, testdict, sigdata_only=True)

		# Create a GET request for the view with both a URL access token and a URL signature
		vrequest_GET = self.requestfactory.get(
			merge_url_querystring(
				guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'), {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token,
				}, query_lowercase=False))
		vrequest_GET.user = AnonymousUser()

		# Verify that the request was blocked and a bad request was returned
		response_GET = apiview(vrequest_GET)
		self.assertEqual(response_GET.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_GET.content.decode('utf-8'))
		
		# Create a GET request for the view with a header access token and a data signature
		vrequest_GET2 = self.requestfactory.get(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'))
		vrequest_GET2.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_GET2, { 'token': self.access1_token.token })

		# Verify that the request was blocked and that a bad request was returned
		response_GET2 = apiview(vrequest_GET2)
		self.assertEqual(response_GET2.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_GET2.content.decode('utf-8'))


		# Create a POST request for the view with a URL access token and a data signature
		vrequest_POST = self.requestfactory.post(
			merge_url_querystring('/api/view', {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token
				}, query_lowercase=False),
			json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest_POST.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_POST, sig)

		# Verify that the request was blocked and a bad request was returned
		response_POST = apiview(vrequest_POST)
		self.assertEqual(response_POST.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST.content.decode('utf-8'), 
			msg='Expected error codes not present in response. View response: %r' % response_POST.content.decode('utf-8'))

		# Create a POST request for the view with a header access token and a data signature
		vrequest_POST2 = self.requestfactory.post('/api/view', 
			json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest_POST2.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_POST2, sig)
		self.attachRequestFactoryHeaders(vrequest_POST2, { 'token': self.access1_token.token })

		# Verify that the request was blocked and a bad request was returned
		response_POST2 = apiview(vrequest_POST2)
		self.assertEqual(response_POST2.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST2.content.decode('utf-8'))

		# Create a request for the view with a signed URL and signature components attached as headers
		vrequest_POST3 = self.requestfactory.post(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'),
			json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest_POST3.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_POST3, sig)

		# Verify that the request was blocked and a bad request was returned
		response_POST3 = apiview(vrequest_POST3)
		self.assertEqual(response_POST3.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST3.content.decode('utf-8'))

		# Create a GET request for the view with access tokens attached to both the URL and attached as a header
		vrequest_GET3 = self.requestfactory.get(merge_url_querystring('/api/view', {
				sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token
			}, query_lowercase=False))
		vrequest_GET3.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_GET3, { 'token': self.access1_token.token })

		# Verify that the request was blocked and a bad request was returned
		response_GET3 = apiview(vrequest_GET3)
		self.assertEqual(response_GET3.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_GET3.content.decode('utf-8'))
		
		# Create a post request with a signed URL and access token in body.
		testdict_POST4 = copy.deepcopy(testdict)
		testdict_POST4.update({ 'token': self.access1_token.token })
		vrequest_POST4 = self.requestfactory.post(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'),
			json.dumps(testdict_POST4, sort_keys=True), content_type='application/json')
		vrequest_POST4.user = AnonymousUser()
		
		response_POST4 = apiview(vrequest_POST4)
		self.assertEqual(response_POST4.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST4.content.decode('utf-8'))

		# Create a post request with a signed URL and signed Body token (access token)
		testdict_POST5 = copy.deepcopy(testdict)
		testdict_POST5.update(sig)
		vrequest_POST5 = self.requestfactory.post(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'),
			json.dumps(testdict_POST5, sort_keys=True), content_type='application/json')
		vrequest_POST5.user = AnonymousUser()
		
		response_POST5 = apiview(vrequest_POST5)
		self.assertEqual(response_POST5.status_code, 400,
			msg='Unexpected status code, expected code 400, received code %r. Message response: %r'
				% (response_POST5.status_code, response_POST5.content))
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST5.content.decode('utf-8'))
		
		# Create a post request with a URL token and signed Body token (access token)
		testdict_POST6 = copy.deepcopy(testdict)
		testdict_POST6.update(sig)
		vrequest_POST6 =  self.requestfactory.post(
			merge_url_querystring('/api/view', {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token
				}, query_lowercase=False),
			json.dumps(testdict_POST6, sort_keys=True), content_type='application/json')
		vrequest_POST6.user = AnonymousUser()
		
		response_POST6 = apiview(vrequest_POST6)
		self.assertEqual(response_POST6.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST6.content.decode('utf-8'))
		
		# Create a post request with a Header token and signed header token (access token)
		testdict_POST7 = copy.deepcopy(testdict)
		testdict_POST7.update(sig)
		vrequest_POST7 = self.requestfactory.post('/api/view', 
			json.dumps(testdict_POST7, sort_keys=True), content_type='application/json')
		vrequest_POST7.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_POST7, {'token': self.access1_token.token})
		
		response_POST7 = apiview(vrequest_POST7)
		self.assertEqual(response_POST7.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST7.content.decode('utf-8'))
		
		# Create a post request with a Body signature and Body token (access token)
		testdict_POST8 = copy.deepcopy(testdict)
		testdict_POST8.update(sig)
		testdict_POST8.update({'token': self.access1_token.token})
		vrequest_POST8 = self.requestfactory.post('/api/view', 
			json.dumps(testdict_POST8, sort_keys=True), content_type='application/json')
		vrequest_POST8.user = AnonymousUser()
		
		response_POST8 = apiview(vrequest_POST8)
		self.assertEqual(response_POST8.status_code, 400)
		self.assertTrue(sapicodes.API_INVALID_CREDENTIALS in response_POST8.content.decode('utf-8'))
		
	def test_ApiRequest_valid_user_url_token_signature_GET_POST(self):
		'''	Test api_request permission checking. User with permission attempts to view a view
			using a valid access token. Expected result: view access verified via mock object.
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.pk == self.user1.pk,
			allowed_http_methods_token_access=('GET','POST'),
			apiaccess_token_model=ApiAccessToken,
			queryparam_accesstoken=sapicodes.API_ACCESS_TOKEN_QUERY_PARAM)(mview)

		# Create a GET request for the view
		vrequest_GET_token = self.requestfactory.get(
			merge_url_querystring('/api/view', {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token
				}, query_lowercase=False))
		vrequest_GET_token.user = AnonymousUser()

		# Verify that the user was able to access the view with the GET token request
		response_GET_token = apiview(vrequest_GET_token)	
		self.assertEqual(response_GET_token.status_code, 200,
			msg='Request fails on valid api_request configuration. Response content: %s'
				% response_GET_token.content)
		self.assertEqual(response_GET_token.content, mview.return_value.content)

		# Validate that the data can be retrieved via a URL token
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		vrequest_POST_token = self.requestfactory.post(merge_url_querystring('/api/view', {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token
				}, query_lowercase=False), 
			json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest_POST_token.user = AnonymousUser()

		# Verify that the user was able to access the view with the POST token request
		response_POST_token = apiview(vrequest_POST_token)
		self.assertEqual(response_POST_token.status_code, 200)
		self.assertEqual(response_POST_token.content, mview.return_value.content)

		# Verify that the view is accessible also via a signed URL
		vrequest_GET_url = self.requestfactory.get(
			guru_auth.create_signed_url(self.access1.access_id, self.access1.secret_key, '/api/view'))
		vrequest_GET_url.user = AnonymousUser()

		# Verify that the user is able to access the view with the GET signed URL
		response_GET_url = apiview(vrequest_GET_url)
		self.assertEqual(response_GET_url.status_code, 200)
		self.assertEqual(response_GET_url.content, mview.return_value.content)

		# Create a signed POST request for the view to ensure that the view is accessible via
		# a data signature
		sig1 = guru_auth.create_signature(self.access1.access_id, self.access1.secret_key, 
			testdict, sigdata_only=True)
		vrequest_POST_sig = self.requestfactory.post(
			'/api/view', json.dumps(testdict, sort_keys=True), content_type='application/json')
		vrequest_POST_sig.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_POST_sig, sig1)

		response_POST_sig = apiview(vrequest_POST_sig)
		self.assertEqual(response_POST_sig.status_code, 200)
		self.assertEqual(response_POST_sig.content, mview.return_value.content)

	def test_ApiRequest_token_disabled_GET(self):
		'''	Test api_request permission checking. User with permission attempts to access a view
			using valid access tokens, but where token access has been turned of. Expected result:
			view access denied via tokens.
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.pk == self.user1.pk)(mview)

		# Create a token GET request (URL) for the view
		vrequest_GET_token_URL = self.requestfactory.get(
			merge_url_querystring('/api/view', {
					sapicodes.API_ACCESS_TOKEN_QUERY_PARAM: self.access1_token.token,
				}, query_lowercase=False))
		vrequest_GET_token_URL.user = AnonymousUser()

		# Verify that the request was denied
		response_GET_token_url = apiview(vrequest_GET_token_URL)
		self.assertEqual(response_GET_token_url.status_code, 401)

		# Create a token GET request for the view (header)
		vrequest_GET_token_header = self.requestfactory.get('/api/view')
		vrequest_GET_token_header.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_GET_token_header, {
				'token': self.access1_token.token,
			})

		# Verify that the request was denied
		response_GET_token_header = apiview(vrequest_GET_token_header)
		self.assertEqual(response_GET_token_header.status_code, 401)

	def test_ApiRequest_token_headers_valid(self):
		'''	Test api_request permission checking. User with permission attempts to access a view
			using valid access tokens. (Token delivered via the request headers.)
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.pk == self.user1.pk,
			allowed_http_methods_token_access=('GET',),
			apiaccess_token_model=ApiAccessToken,
			request_header_accesstoken='token')(mview)

		# Create a token GET request (header) for the view
		vrequest_GET_token = self.requestfactory.get('/api/view')
		vrequest_GET_token.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_GET_token, { 'token': self.access1_token.token })

		# Verify that the request was able to access the resource
		vresponse_GET_token = apiview(vrequest_GET_token)
		self.assertEqual(vresponse_GET_token.status_code, 200)
		self.assertEqual(vresponse_GET_token.content, mview.return_value.content)

		# Create a token GET request (header) for a non-authorized user
		vrequest_GET_token_unauthorized = self.requestfactory.get('/api/view')
		vrequest_GET_token_unauthorized.user = AnonymousUser()
		self.attachRequestFactoryHeaders(vrequest_GET_token_unauthorized, { 'token': self.access2_token.token })

		# Verify that the request is denied
		response_GET_token_unauthorized = apiview(vrequest_GET_token_unauthorized)
		self.assertEqual(response_GET_token_unauthorized.status_code, 403)

	def test_ApiRequest_token_body_valid(self):
		'''	Test api_request permission checking. User with permission attempts to access a view
			using valid access token. (Token delievered via the request body.)
		'''
		mview = mock.Mock(__name__=create_token(15), return_value=HttpResponse(create_token(50)))
		apiview = api_request(lambda user, request, args, kwargs: user.pk == self.user1.pk,
			allowed_http_methods_token_access=('POST',),
			apiaccess_token_model=ApiAccessToken,
			request_body_accesstoken='token')(mview)

		# Create a token GET request (header) for the view
		testdict = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict.update({ 'token': self.access1_token.token })
		vrequest_POST_body = self.requestfactory.post('/api/view', 
			json.dumps(testdict), content_type='application/json')
		vrequest_POST_body.user = AnonymousUser()

		# Verify that the view is accessible via a body token
		response_POST_body = apiview(vrequest_POST_body)
		self.assertEqual(response_POST_body.status_code, 200)
		self.assertEqual(response_POST_body.content, mview.return_value.content)

		# Create a token POST request (body) for a non-authorized user
		testdict_unauthorized = dict((create_token(10), create_token(25)) for i in range(0, 3))
		testdict_unauthorized.update({ 'token': self.access2_token.token })
		vrequest_POST_token_unauthorized = self.requestfactory.post('/api/view',
			json.dumps(testdict_unauthorized), content_type='application/json')
		vrequest_POST_token_unauthorized.user = AnonymousUser()

		# Verify that request is denied
		response_POST_token_unauthorized = apiview(vrequest_POST_token_unauthorized)
		self.assertEqual(response_POST_token_unauthorized.status_code, 403)