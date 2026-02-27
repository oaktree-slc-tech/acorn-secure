#!/usr/bin/python
import json, sys, random, string, os, datetime, traceback, logging
from functools import wraps

import six
from six.moves import urllib

from django.core.exceptions import ObjectDoesNotExist
from django.views.defaults import page_not_found, server_error
from django.template import Context, RequestContext, loader, \
	Template, TemplateDoesNotExist
from django.http import HttpResponse, HttpResponseBadRequest, HttpResponseForbidden
from django.utils.safestring import mark_safe

from django.views.decorators.csrf import csrf_exempt, csrf_protect, requires_csrf_token
from django.views.decorators.cache import never_cache

from django.utils.encoding import force_bytes

from guru import apisettings as gapicodes
from guru.helpers import parse_request, encode_request_META_keyname, operation_results
from guru.helpers.compatability import guru_page_not_found, guru_user_authenticated
from guru.views import bad_request
from guru.errors import ConfigurationError, ParseError
import guru.auth as guru_auth
from guru.helpers.utils import secure as secure_utils

from . import apisettings as sapicodes
from .models import ApiAccess

logger = logging.getLogger(__name__)


# Helper data structures
AUTH_META_KEYNAMES = dict((keyname, encode_request_META_keyname(keyname)) 
	for keyname in (guru_auth.ACCESS_ID, guru_auth.DATESTAMP_TAG, guru_auth.SIG, guru_auth.SIG_METHOD))


# Decorator Functions

def api_request(required_permission, 
		api_request_authentication=None,
		allowed_http_methods_url_signature=('GET',),
		allowed_http_methods_data_signature=('POST', 'PUT'),
		allowed_http_methods_token_access=None,
		apiaccess_model=ApiAccess,
		apiaccess_token_model=None,
		queryparam_accessid=sapicodes.API_ACCESS_ID_QUERY_PARAM,
		queryparam_accesstoken=None,
		request_header_accesstoken=None,
		request_body_accesstoken=None,
		url_safe=':,', allow_formencoded=False):
	'''	Makes the view CSRF exempt for POST/PUT requests and checks the data signature to ensure that it 
		comes from a trusted source: Supported access methods (in the order in which they are tried).
	
		* Custom authorization callback which can be used to support bearer tokens or JSON web tokens.
			The function/callable should use request headers (or other parameters) to match the a 
			request instance to a user. Permissions to access the endpoint/view are assessed separately
			via `required_permission`.
		* HMAC-SHA1 signature access. The signature may be applied to a URL or to the request data. 
			The signature is calculated from a secret key, associated with an Access ID.
		* Token access. Tokens are unique strings assigned to users that, when attached to a request
			via a URL parameter or request header, allows the request to bypass the normal authentication
			procedure. By default, token access is disabled. To enable for a specific view, 
			an apiaccess_token_model must be provided along with a iterable of allowed http methods,
			a query parameter (if passing the token via the URL is desired), and a request header 
			(if passing the token via the request header is desired).

		@input required_permission (function or string): Required permission may be
			either a Django permissions string or a callable function
			which accepts a user object as a parameter.

			If required_permission is a permissions string, the 
			user.has_perm method will be used to determine if the 
			user associated with the request has the required 
			permissions to access the requested resource.

			If a callable method or function, required_permission should
			take a user object and the Django request and then return True if the user
			has permissions to access the object or False if not.

			required_permission function signature (when passed a function):

			required_permission(suser, request)
				@input user (Django User): Django user model which should be checked for permission
				@input request (Django request object)
				@input vargs (tuple): Arguments provided to the view
				@input vkwargs (dict): Keyword arguments provided to the view

				@returns bool: True if the user has access to the view/endpoint, False otherwise

		@input api_request_authentication (function, default=None): function which can be used
			to authorize access to a view protected by the decorator using a custom authentication method. 
			Should accept the Django request and return a User instance. If no user can be matched to the request, 
			the method should return None.

			api_request_authentication(request, vargs, vkwargs):
				@input request (Django request object)
				@input vargs (tuple): Arguments provided to the view
				@input vkwargs (dict): Keyword arguments provided to the view

				@returns user instance or None:

		@input allowed_http_methods_url_signature (tuple, default=tuple('GET')): A tuple or list of http
			methods which can be authenticated via a URL signature (rather than a body/header signature).
			By default, only GET requests can be authenticated via a URL signature.
		@input allowed_http_methods_data_signature (tuple, default=tuple('POST', 'PUT')): A tuple or list of
			http methods which can be authenticated via a data signature (rather than a URL signature).
			By default, only PUT and POST requests can be authenticated via a data signature.
		
		@input apiaccess_model (Model subclass which implements BaseApiAccess API, default=secure.models.ApiAccess):
			Model which should be used to retrieve the access ID/secret key combination and determine
			whether the user has access to the requested resource.
		@input apiaccess_token_model (Model subclass which implements the BaseApiToken API, default=None): 
			Model which should be used to retrieve access tokens from and determine whether the user has access
			to the requested resource. When the model is None, token access is disabled.
		
		@input queryparam_accessid (str, default='AccessID'): Querystring parameter which should be used to retrieve
			the access ID parameter from the request.
		@input queryparam_accesstoken (str, default=None): Querystring parameter which should be used to retrieve
			the access token parameter from the request. When None, token access is disabled.

		@input request_header_accesstoken (str, default=None): HTTP header which should be used to retrieve
			the access token from a request. When None, token access is disabled.
		@input request_body_accesstoken (str, default=None): Body parameter which should be used to retrieve
			the access token from a request. When None, token access (as a body parameter) is disabled

		@input url_safe (str, default=':'). Characters which should be declared as URL safe. Used when
			checking URL signature parameters.
		@input allow_formencoded (bool, default=False): allow requests that are form encoded in addition
			to requests where the data is embedded in the JSON body.

		@returns: If the user does not have the permissions required to access 
			the resource, api_request will return 403, otherwise, it will
			return an appropriately wrapped version of the input view.
	'''
	allowed_http_methods_token_access = allowed_http_methods_token_access or tuple()

	# Ensure that api_request_authorization is a callable function
	if api_request_authentication and not callable(api_request_authentication):
		raise TypeError('api_request_authorization must be a callable function')

	def decorator(view):

		# Check the incoming request to see if it is a POST
		# and then validate the JSON post signature
		@csrf_exempt
		@never_cache
		def _view(request, *args, **kwargs):

			# Response for failed requests
			apiresponse = { gapicodes.API_STATUS: gapicodes.API_FAIL }

			@csrf_protect
			@never_cache
			def protected_view(request, *args, **kwargs):
				return view(request, *args, **kwargs)

			def check_userperms(suser):
				'''	Closure used to verify that the user has the required resources necessary
					to access the resource.
					@input user (Django User model object or subclass)
				'''
				if callable(required_permission): return required_permission(suser, request, args, kwargs)
				if isinstance(required_permission, six.string_types):
					return suser.has_perm(required_permission)
				raise TypeError('required_permission must either be a callable function or string')

			
			# Determine the type of request: JSON or form-encoded
			parse_formencoded = allow_formencoded \
				and gapicodes.HTTP_CONTENT_FORM_ENCODED.lower() in request.content_type.lower() \
				and not gapicodes.HTTP_CONTENT_JSON.lower() in request.content_type.lower()


			# Ensure that only one set of access credentials are in use for the request

			# Parse request body to test for duplicate access credentials
			try: auth_rdata = parse_request(request.body)
			except ParseError as err:
				logger.debug('Error when parsing request body: %s' % err)
				auth_rdata = {}

			# Determine if the user is attempting to use an access token and a signed URL:
			# 1. access ID and access token in URL
			# 2. access ID in URL, access token in headers
			# 3. access ID in URL, access token in body
			if (request.GET.get(queryparam_accessid) and request.GET.get(queryparam_accesstoken)) \
				or (request.META.get(encode_request_META_keyname(request_header_accesstoken or '')) 
					and request.GET.get(queryparam_accessid)) \
				or (isinstance(auth_rdata, dict) and auth_rdata.get(request_body_accesstoken) and request.GET.get(queryparam_accessid)):
				apiresponse.update({
						gapicodes.API_ERROR: sapicodes.API_INVALID_CREDENTIALS,
						gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_ID_ACCESS_TOKEN,
					})
				return operation_results(apiresponse, badrequest=True)

			# Determine if the user is attempting to use an access token and a data signature
			# 1. Access token in the URL and access ID in headers
			# 2. Access token and access ID in the headers
			# 3. Access token in the body and access ID in headers
			# 4. Access token in the URL and access ID in the body
			# 5. Access token and access ID in the body
			# 6. Access token in the headers and access ID in the body
			elif (request.GET.get(queryparam_accesstoken) 
					and request.META.get(encode_request_META_keyname(guru_auth.ACCESS_ID or ''))) \
				or (request.META.get(encode_request_META_keyname(request_header_accesstoken or ''))
					and request.META.get(encode_request_META_keyname(guru_auth.ACCESS_ID or ''))) \
				or ((isinstance(auth_rdata, dict) and auth_rdata.get(request_body_accesstoken))
					and request.META.get(encode_request_META_keyname(guru_auth.ACCESS_ID or ''))) \
				or (request.GET.get(queryparam_accesstoken) and auth_rdata.get(guru_auth.ACCESS_ID)) \
				or ((isinstance(auth_rdata, dict) and auth_rdata.get(request_body_accesstoken)) \
					 and auth_rdata.get(guru_auth.ACCESS_ID)) \
				or (request.META.get(encode_request_META_keyname(request_header_accesstoken or '')) 
					and auth_rdata.get(guru_auth.ACCESS_ID)):
				apiresponse.update({
						gapicodes.API_ERROR: sapicodes.API_INVALID_CREDENTIALS,
						gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_ID_ACCESS_TOKEN,
					})
				return operation_results(apiresponse, badrequest=True)

			# Determine if the user is attempting to use a signed URL and a data signature
			# or a signature in both the body and the headers
			# 1. Access ID in the signed URL and the headers
			# 2. Access ID in the signed URL and the body
			# 3. Access ID in the headers and the body
			elif (request.GET.get(queryparam_accessid) 
					and request.META.get(encode_request_META_keyname(guru_auth.ACCESS_ID or ''))) \
				or (request.GET.get(queryparam_accessid) and auth_rdata.get(guru_auth.ACCESS_ID)) \
				or (request.META.get(encode_request_META_keyname(guru_auth.ACCESS_ID or '')) \
					and (isinstance(auth_rdata, dict) and auth_rdata.get(guru_auth.ACCESS_ID))):
				apiresponse.update({
						gapicodes.API_ERROR: sapicodes.API_INVALID_CREDENTIALS,
						gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_ID_URL_ACCESS_ID_HEADER,
					})
				return operation_results(apiresponse, badrequest=True)

			# Determine if the user is attempting to use a token in the URL and in the headers or body
			# 1. Access token in the URL and the headers
			# 2. Access token in URL and the body
			# 3. Access token in the headers and body
			elif (request.GET.get(queryparam_accesstoken)
					and request.META.get(encode_request_META_keyname(request_header_accesstoken or ''))) \
				or (request.GET.get(queryparam_accesstoken) and auth_rdata.get(request_body_accesstoken)) \
				or (request.META.get(encode_request_META_keyname(request_header_accesstoken or ''))
					and auth_rdata.get(request_body_accesstoken)):
				apiresponse.update({
						gapicodes.API_ERROR: sapicodes.API_INVALID_CREDENTIALS,
						gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_TOKEN_URL_ACCESS_TOKEN_HEADER,
					})
				return operation_results(apiresponse, badrequest=True)


			# Custom authentication method: use for request instances that do not 
			# have an authenticated user instance associated with them.
			if not request.user.is_authenticated and api_request_authentication:

				# Retriev user instance
				_user = api_request_authentication(request, args, kwargs)

				# Custom authentication may be used alongside API access or secure API credentials.
				# If the authentication method was not able to retrieve a user instance,
				# the decorator should proceed to the other authentication methods.
				if _user:

					# Check that API user has access to requested resource
					try: upass = check_userperms(_user)
					except ObjectDoesNotExist:
						return guru_page_not_found(request, err)

					if upass:
						setattr(request, 'user', _user)
						return view(request, *args, **kwargs)

					# User instance is known but does not have access to the resource
					return HttpResponseForbidden(json.dumps(apiresponse))
			
			# Request from authenticated and active user
			if request.user.is_active and guru_user_authenticated(request.user):

				# Check that API user has access to requested resource
				try: upass = check_userperms(request.user)
				except ObjectDoesNotExist as err:
					return guru_page_not_found(request, err)

				# If permission, grant access to the resource
				if upass:
					return protected_view(request, *args, **kwargs)

				# Session authentication/permission check failed
				return HttpResponseForbidden(json.dumps(apiresponse))

			
			# Signed URL
			if request.method in allowed_http_methods_url_signature:

				# Retrieve query string parameters
				if request.method == 'GET':
					queryparams = request.GET
				else:
					# Retrieve the query parameters from the full path
					queryparams = guru_auth.signed_get_url_signature_components(
						request.get_full_path())

				
				# Retrieve access ID from the query string parameters
				access_id = queryparams.get(queryparam_accessid)

				if access_id is not None:

					# Confirm request and URL signature
					try:
						api_access = apiaccess_model.objects.get(access_id=access_id)
						
						# Check URL signature
						if guru_auth.check_signed_url(
							str(api_access.secret_key), request.get_full_path(), 
							method=request.method.upper(), url_safe=url_safe):
							
							# Check that API user has access to requested resource
							try: upass = check_userperms(api_access.user)
							except ObjectDoesNotExist as err:
								return guru_page_not_found(request, err)

							# If permission, grant access to the resource
							if upass:
								request.user = api_access.user
								return view(request, *args, **kwargs)

							# User does not have access to the requested resource
							else:
								apiresponse.update({
										gapicodes.API_ERROR: sapicodes.API_ACCESS_DENIED,
										gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_DENIED,
									})

						# Invalid URL signature
						else:
							apiresponse.update({
									gapicodes.API_ERROR: sapicodes.API_INVALID_URL_SIG,
									gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_URL_SIG,
								})

					# Access ID does not exist
					except apiaccess_model.DoesNotExist:
						apiresponse.update({
								gapicodes.API_ERROR: sapicodes.API_INVALID_ACCESS_ID,
								gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_ACCESS_ID,
							})

						# Return 'Unauthorized (401)' response
						return HttpResponse(json.dumps(apiresponse), status=401)
					
					# Signed URL access failed	
					return HttpResponseForbidden(json.dumps(apiresponse))

				
			# Data Signature (included in body or headers)
			if request.method in allowed_http_methods_data_signature:

				# Skip data signature check: form-encoded data
				if parse_formencoded:
					srequest = None

				# Try to parse the request body to JSON
				else:

					try: srequest = parse_request(request.body)
					except Exception as err:
						logger.error('Error when parsing request body: %s' % err)
						apiresponse.update({
								gapicodes.API_ERROR: gapicodes.API_PARSE_ERROR,
								'details': '%s' % err,
							})
						return operation_results(apiresponse, badrequest=True)

				if srequest:

					# Check request headers (META) for access credentials
					if isinstance(srequest, dict) \
						and all(map(lambda metakey: request.META.get(metakey), AUTH_META_KEYNAMES.values())):
						access_id = request.META.get(AUTH_META_KEYNAMES.get(guru_auth.ACCESS_ID))
						
						# Create credentials dictionary for authentication
						srequest.update(guru_auth.credentials2json(
							access_id,
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.DATESTAMP_TAG)),
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.SIG)),
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.SIG_METHOD))))

					# Retrieve AccessID and other access credentials from request body
					elif isinstance(srequest, dict):
						access_id = srequest.get(guru_auth.ACCESS_ID)
					else:
						access_id = None

					if access_id is not None:

						try: api_access = apiaccess_model.objects.get(access_id=access_id)
						
						# Access ID does not exist
						except apiaccess_model.DoesNotExist:
							return HttpResponse(json.dumps({
								gapicodes.API_ERROR: sapicodes.API_INVALID_ACCESS_ID,
								gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_ACCESS_ID,
							}), status=401)
						
						if guru_auth.check_signature(str(api_access.secret_key), srequest):

							# Check that API user has access to requested resource
							try: upass = check_userperms(api_access.user)
							except ObjectDoesNotExist as err:
								return guru_page_not_found(request, err)

							# If permission grant access to the resource
							if upass:
								request.user = api_access.user 
								return view(request, *args, **kwargs)

							# User does not have access to the requested resource
							else:
								apiresponse.update({
										gapicodes.API_ERROR: sapicodes.API_ACCESS_DENIED,
										gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_DENIED,
									})

						# Invalid data signature
						else:
							apiresponse.update({
									gapicodes.API_ERROR: sapicodes.API_INVALID_DATA_SIG,
									gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_DATA_SIG,
								})

						# Data signature failed
						return HttpResponseForbidden(json.dumps(apiresponse))

				
			# Token Access
			if apiaccess_token_model and request.method in allowed_http_methods_token_access:

				# Retrieve the access token from the query parameters, headers, or body of the request
				if queryparam_accesstoken and request.GET.get(queryparam_accesstoken):
					atoken = request.GET.get(queryparam_accesstoken)
				elif request_header_accesstoken and request.META.get(
					encode_request_META_keyname(request_header_accesstoken)):
					atoken = request.META.get(encode_request_META_keyname(request_header_accesstoken))
				elif auth_rdata.get(request_body_accesstoken):
					atoken = auth_rdata.get(request_body_accesstoken)
				else: atoken = None

				if atoken:

					try:
						atoken_apiaccess = apiaccess_token_model.objects.get(pk=atoken)

						# Check that the API user has access to the requested resource
						try: upass = check_userperms(atoken_apiaccess.user)
						except ObjectDoesNotExist as err:
							return guru_page_not_found(request, err)

						# If permission, grant access to the resource
						if upass:
							request.user = atoken_apiaccess.user
							return view(request, *args, **kwargs)

						# User does not have access to the request resource
						else:
							apiresponse.update({
									gapicodes.API_ERROR: sapicodes.API_ACCESS_DENIED,
									gapicodes.API_MESSAGE: sapicodes.API_ERROR_ACCESS_DENIED,
								})

					# Access token does not exist
					except apiaccess_token_model.DoesNotExist:
						apiresponse.update({
								gapicodes.API_ERROR: sapicodes.API_INVALID_ACCESS_TOKEN,
								gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_ACCESS_TOKEN,
							})
						return HttpResponse(json.dumps(apiresponse), status=401)

					# Access token access failed
					return HttpResponseForbidden(json.dumps(apiresponse))


			# Missing or invalid access credentials (or unable to locate credentials)
	                        

			# All access methods failed, return 401
			apiresponse.update({
					gapicodes.API_ERROR: sapicodes.API_ACCESS_DENIED,
					gapicodes.API_MESSAGE: sapicodes.API_ERROR_MISSING_CREDENTIALS,
				})
			return HttpResponse(json.dumps(apiresponse), status=401)

		return wraps(view)(_view)

	return decorator


def server_encrypt_data(val, fernet=None, keys=None):
	'''	Encrpyt the provided data using the application's default settings

		@input val (bytes): Value to be encrypted

		@returns bytes
	'''	
	from . import hkdf
	fernet = fernet or hkdf._init_fernet_encryption(hkdf.default_fernet_keys(keys=keys))
	return secure_utils.server_encrypt_data(val, fernet=fernet)


def server_decrypt_data(eval, fernet=None, keys=None):
	'''	Decrpt the provided data using the application's default settings

		@input eval (bytes): Value to be decrpyted

		@returns bytes
	'''
	from . import hkdf
	fernet = fernet or hkdf._init_fernet_encryption(hkdf.default_fernet_keys(keys=keys))
	return secure_utils.server_decrypt_data(eval, fernet=fernet)


def masked_value(val, **kwargs):
	'''	Mask the provided value

		@input visible_digits (int, default=4): number of visible digits at the beginning and
			ending of the 
	'''
	return mark_safe(secure_utils.masked_value(val, **kwargs))

