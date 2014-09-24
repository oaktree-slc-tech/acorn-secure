#!/usr/bin/python
import json, sys, random, string, os, datetime, traceback
from functools import wraps

import six

from django.views.defaults import permission_denied, page_not_found, server_error
from django.template import Context, RequestContext, loader, \
	Template, TemplateDoesNotExist
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest

from django.views.decorators.csrf import csrf_exempt, csrf_protect, requires_csrf_token
from django.views.decorators.cache import never_cache

import guru.auth as guru_auth
from .models import ApiAccess

from guru.helpers import parse_request
from guru.views import bad_request


# Decorator Functions

def api_request(required_permission):
	'''Makes the view CSRF exempt for POSTS requests and checks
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

		@returns: If the user does not have the permissions required to access 
		the resource, api_request will return permission_denied, otherwise, it will
		return an appropriately wrapped version of the input view.
	'''

	def decorator(view):

		# Check the incoming request to see if it is a POST
		# and then validate the JSON post signature
		@csrf_exempt
		@never_cache
		def _view(request, *args, **kwargs):
			'''
			Validate the request using request headers, request parameters or json signatures.
			@param request (django.http.HttpRequest): the request for parsing parameters and headers
			'''
			assert isinstance(request, HttpRequest)

			@csrf_protect
			@never_cache
			def protected_view(request, *args, **kwargs):
				return view(request, *args, **kwargs)

			def check_userperms(suser):
				'''	Closure used to verify that the user has the required resources necessary
					to access the resource.
					@input user (Django User model object or subclass)
				'''
				if callable(required_permission): return required_permission(suser, request)
				if isinstance(required_permission, six.string_types):
					return suser.has_perm(required_permission)
				raise TypeError('required_permission must either be a callable function or string')
			
			def check_headers(request, *args, **kwargs):
				url = request.build_absolute_uri(request.path)
				headers = request.META
				access_id = headers.get(guru_auth.ACCESS_ID.lower())
				created = headers.get(guru_auth.DATESTAMP_TAG.lower())
				signature = headers.get(guru_auth.SIG.lower())
				method = headers.get(guru_auth.SIG_METHOD.lower())
				result = None
				
				data = guru_auth.credentialsToJson(url, access_id, created, signature, method)
				if data:
					try:
						api_access = ApiAccess.objects.get(access_id=access_id)
						guru_auth.check_signature(api_access.secret_key, data)
						# Check that API user has access to requested resource
						if check_userperms(api_access.user):
							result = view(request, *args, **kwargs)
					
					except: result = None
				return result

			# Request from authenticated and active user
			if request.user.is_active and request.user.is_authenticated():
				if check_userperms(request.user):
					return protected_view(request, *args, **kwargs)

			# Signed URL - GET Request
			elif request.method == 'GET':

				# Confirm request and URL signature
				signature = request.GET.get('Signature')
				access_id = request.GET.get('AccessID')
				
				result = None

				if signature and access_id:
					try:
						api_access = ApiAccess.objects.get(access_id=access_id)
						if guru_auth.check_signed_get_url(
							str(api_access.secret_key), request.get_full_path()):
							# Check that API user has access to requested resource
							if check_userperms(api_access.user):
								return view(request, *args, **kwargs)
	
					except: result = bad_request(request)
				
				# No signature found in paramters, time to try the headers
				if not result:
					result = check_headers(request, *args, **kwargs)
				if not result:
					result = bad_request(request)
				return result

			# Signed POST or PUT Request
			elif request.method == 'POST' or request.method == 'PUT':

				
				# CHeck signature credentials first for post and put requests
				result = check_headers(request, *args, **kwargs)
				
				if not result:
					# Try to parse the request body to JSON
					try: srequest = parse_request(request.body)
					except:
						print traceback.print_exc()
						return bad_request(request)
	
					if srequest:
						# Retrieve AccessID and Secret Key
						access_id = srequest.get(guru_auth.ACCESS_ID)
						if access_id is not None:
	
							try:
								# Check signature
								api_access = ApiAccess.objects.get(access_id=access_id)
								if guru_auth.check_signature(
									str(api_access.secret_key), srequest):
									if check_userperms(api_access.user):
										return view(request, *args, **kwargs)
	
							except:
								return permission_denied(request)
				if not result:
					result = bad_request(request)
				return result
			
			# Check for user permissions or a signed URL
			# if request.method == 'GET':
				
				# Browser request
			# 	if callable(required_permission):
			#		if request.user.has_perm(required_permission):
			#			return protected_view(request, *args, **kwargs)

				# Validate signed URL
			#	elif request.GET.get('Signature'):
					
			#		access_id = request.GET.get('AccessID')
			#		try:
			#			api_access = ApiAccess.objects.get(access_id=access_id)
			#			if guru_auth.check_signed_get_url(str(api_access.secret_key),
			#				request.get_full_path()):
							# request.user = api_access.use
			#				return view(request, *args, **kwargs)
			#		except: return bad_request(request)
					
			#		return permission_denied(request)

				# Invalid access credentials
			#	else: return permission_denied(request)
			
			# Check for user permissions or for a signed API request
			# elif request.method == 'POST':

				# Try to parse the request body to JSON
				# try: request_ = json.loads(request.body)
				# except: request_ = None

				# Check to see if the user has permissions for the view
				# if request.user.has_perm(required_permission):
				#	return protected_view(request, *args, **kwargs)

				# Check action signature
			#	if request_:

					# Retrieve access ID from request, try to retrieve 
					# secret key, compare signatures to ensure request
					# is from a trusted source
			#		access_id = request_.get(guru_auth.ACCESS_ID, None)
			#		if access_id is not None:
						
						# Check signature
			#			try:
			#				api_client = False
			#				api_access = ApiAccess.objects.get(access_id=access_id)
			#				api_client = guru_auth.check_signature(
			#					str(api_access.secret_key), request_)
			#				if api_client:
								# request.user = api_access.user
			#					return view(request, *args, **kwargs)

						# API key does not exist
			#			except ApiAccess.DoesNotExist: return permission_denied(request)
						
						# Error while checking the signature
			#			except: return bad_request(request)

					# No valid API access key, deny request
			#		else: return permission_denied(request)
				
			#	else: return bad_request(request)

			return permission_denied(request)

		return wraps(view)(_view)

	return decorator
