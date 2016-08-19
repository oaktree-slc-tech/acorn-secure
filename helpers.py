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

from django.views.decorators.csrf import csrf_exempt, csrf_protect, requires_csrf_token
from django.views.decorators.cache import never_cache

from guru.helpers import parse_request, encode_request_META_keyname
from guru import apisettings as gapicodes
from guru.views import bad_request
from guru.errors import ConfigurationError
import guru.auth as guru_auth

from . import apisettings as sapicodes
from .models import ApiAccess


# Helper data structures
AUTH_META_KEYNAMES = dict((keyname, encode_request_META_keyname(keyname)) 
	for keyname in (guru_auth.ACCESS_ID, guru_auth.DATESTAMP_TAG, guru_auth.SIG, guru_auth.SIG_METHOD))


# Decorator Functions

def api_request(required_permission, 
		allowed_http_methods_url_signature=('GET',),
		allowed_http_methods_data_signature=('POST', 'PUT'),
		apiaccess_model=ApiAccess,
		queryparam_accessid='AccessID'):
	'''Makes the view CSRF exempt for POST requests and checks
		the post signature to ensure that it comes from a trusted
		source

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

		@input allowed_http_methods_url_signature (tuple, default=tuple('GET')): A tuple or list of http
			methods which can be authenticated via a URL signature (rather than a body/header signature).
			By default, only GET requests can be authenticated via a URL signature. Methods defined in
			allowed_http_methods_url_signature are not allowed to overlap with methods defined in 
			allowed_http_methods_data_signature.
		@input allowed_http_methods_data_signature (tuple, default=tuple('POST', 'PUT')): A tuple or list of
			http methods which can be authenticated via a data signature (rather than a URL signature).
			By default, only PUT and POST requests can be authenticated via a data signature. Methods defined in
			allowed_http_methods_data_signature are not allowed to overlap with methods defined in
			allowed_http_methods_url_signature.
		@input apiaccess_model (Model subclass which implements ApiAccess API, default=secure.models.ApiAccess):
			Model which should be used to retrieve the access ID/secret key combination and determine
			whether the user has access to the requested resource.
		@input queryparam_accessid (str, default='AccessID'): Querystring parameter which should be used to retrieve
			the access ID parameter of the request.

		@returns: If the user does not have the permissions required to access 
			the resource, api_request will return 403, otherwise, it will
			return an appropriately wrapped version of the input view.
	'''
	# Ensure that methods in allowed_http_methods_url_signature do not 
	# overlap with methods in allowed_http_methods_data_signature
	if len(set(allowed_http_methods_data_signature).intersection(set(allowed_http_methods_url_signature))) > 0:
		raise ConfigurationError(('Unable to create view decorator, there is an overlap between '
			+ 'data signature methods and URL signature methods. %s appear in both lists.')
			% (', '.join(set(allowed_http_methods_data_signature).intersection(set(allowed_http_methods_url_signature)))))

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

			# Request from authenticated and active user
			if request.user.is_active and request.user.is_authenticated():

				# Check that API user has access to requested resource
				try: upass = check_userperms(request.user)
				except ObjectDoesNotExist: return page_not_found(request)

				# If permission, grant access to the resource
				if upass:
					return protected_view(request, *args, **kwargs)

			# Signed URL - GET Request
			elif request.method in allowed_http_methods_url_signature:

				# Retrieve query string parameters
				if request.method == 'GET':
					queryparams = request.GET
				else:
					# Retrieve the query parameters from the full path
					queryparams = guru_auth.signed_get_url_signature_components(
						request.get_full_path())

				# Confirm request and URL signature
				access_id = queryparams.get(queryparam_accessid)

				try:
					api_access = apiaccess_model.objects.get(access_id=access_id)
					
					# Check URL signature
					if guru_auth.check_signed_url(
						str(api_access.secret_key), request.get_full_path(), 
						method=request.method.upper()):
						
						# Check that API user has access to requested resource
						try: upass = check_userperms(api_access.user)
						except ObjectDoesNotExist: return page_not_found(request)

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
					return HttpResponseForbidden(json.dumps(apiresponse))

			# Signed POST or PUT Request
			elif request.method in allowed_http_methods_data_signature:

				# Try to parse the request body to JSON
				try: srequest = parse_request(request.body)
				except: return bad_request(request)

				if srequest:

					# Check request headers (META) for access credentials
					if all(map(lambda metakey: request.META.get(metakey), AUTH_META_KEYNAMES.values())):
						access_id = request.META.get(AUTH_META_KEYNAMES.get(guru_auth.ACCESS_ID))
						# Add authentication components to body for verification
						srequest.update(guru_auth.credentials2json(
							access_id,
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.DATESTAMP_TAG)),
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.SIG)),
							request.META.get(AUTH_META_KEYNAMES.get(guru_auth.SIG_METHOD))))

					# Retrieve AccessID and other access credentials from request body
					else: access_id = srequest.get(guru_auth.ACCESS_ID)

					if access_id is not None:

						try: api_access = apiaccess_model.objects.get(access_id=access_id)
						
						# Access ID does not exist
						except apiaccess_model.DoesNotExist:
							return HttpResponseForbidden(json.dumps({
								gapicodes.API_ERROR: sapicodes.API_INVALID_ACCESS_ID,
								gapicodes.API_MESSAGE: sapicodes.API_ERROR_INVALID_ACCESS_ID,
							}))

						if guru_auth.check_signature(str(api_access.secret_key), srequest):

							# Check that API user has access to requested resource
							try: upass = check_userperms(api_access.user)
							except ObjectDoesNotExist: return page_not_found(request)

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

			return HttpResponseForbidden(json.dumps(apiresponse))

		return wraps(view)(_view)

	return decorator
