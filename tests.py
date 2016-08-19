# RLabs Secure Access API - Unit and Integration Tests
import sys, logging, json, six
import mock
from guru import unittest

from django.http import HttpRequest, HttpResponse
from django.test import TestCase, RequestFactory

from django.contrib.auth.models import AnonymousUser
from django.db.models import signals

import guru.apisettings as gapicodes
import guru.auth as guru_auth
from guru.errors import ConfigurationError
from guru.test import GuruBaseTestCase, mute_signals

from guru.helpers import create_testuser, create_token, encode_request_META_keyname

from .models import ApiAccess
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
		testdict_secure[testdict.keys()[0]] = create_token(25)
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


class ApiRequestDecoratorAccessTests(SecureApiTestCase):
	'''	Test api_request view decorator
	'''

	def attachRequestFactoryHeaders(self, request, headers):
		'''	Attach a dictionary of headers to a request factory request
		'''
		for headername in headers.keys():
			# Convert all header keys to META, add to request meta
			request.META[encode_request_META_keyname(headername)] = headers.get(headername)

	def test_ApiRequest_invalid_configuration(self):
		'''	Test api_request configuration checking. The decorator should throw an error when trying to 
			instantiate with the same method ('DELETE') defined both in the list of data signature and 
			URL signature methods.
		'''
		# Create mock object
		mview = mock.Mock(__name__=create_token(15))
		self.assertRaises(ConfigurationError, lambda: \
			api_request(lambda user, request, args, kwargs: False,
				allowed_http_methods_url_signature=('GET', 'DELETE'),
				allowed_http_methods_data_signature=('POST', 'PUT', 'DELETE')))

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
		# Verify that the user was not able to access the view
		self.assertEqual(response.status_code, 403)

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
		self.assertEqual(response.status_code, 403)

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
		testdict_secure[testdict.keys()[0]] = create_token(25)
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
		'''	Test api-request signature checking (via a header signature): The user provides a correct access ID and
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
		testdict[testdict.keys()[0]] = create_token(25)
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
		self.assertEqual(response.status_code, 403)
		self.assertNotEqual(response.content, mview.return_value.content)