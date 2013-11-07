#!/usr/bin/python
import json, sys, random, string, os, datetime, traceback
from functools import wraps

from django.views.defaults import permission_denied, page_not_found, server_error
from django.template import Context, RequestContext, loader, \
	Template, TemplateDoesNotExist
from django.http import HttpResponse, HttpResponseBadRequest

from django.views.decorators.csrf import csrf_exempt, csrf_protect, requires_csrf_token
from django.views.decorators.cache import never_cache

import guru_auth
from .models import ApiAccess


# Helper Methods

def bad_request(request, template_name='400.html'):
	'''400 error handler'''

	try:
		template = loader.get_template(template_name)
	except TemplateDoesNotExist:
		template = Template('<h1>Bad Request (400)</h1>')
	return HttpResponseBadRequest(template.render(Context({})))


# Decorator Functions

def api_request(required_permission):
	'''Makes the view CSRF exempt for POSTS requests and checks
		the post signature to ensure that it comes from a trusted
		source.'''

	def decorator(view):

		# Check the incoming request to see if it is a POST
		# and then validate the JSON post signature
		@csrf_exempt
		@never_cache
		def _view(request, *args, **kwargs):

			@csrf_protect
			@never_cache
			def protected_view(request, *args, **kwargs):
				return view(request, *args, **kwargs)
			
			# Check for user permissions or a signed URL
			if request.method == 'GET':
				
				# Check user permissions
				if request.user.has_perm(required_permission):
					return protected_view(request, *args, **kwargs)

				# Validate signed URL
				elif request.GET.get('Signature'):
					
					access_id = request.GET.get('AccessID')
					try:
						api_access = ApiAccess.objects.get(access_id=access_id)
						if guru_auth.check_signed_get_url(str(api_access.secret_key),
							request.get_full_path()):
							return view(request, *args, **kwargs)
					except: return bad_request(request)
					
					return permission_denied(request)

				# Invalid access credentials
				else: return permission_denied(request)
			
			# Check for user permissions or for a signed API request
			elif request.method == 'POST':

				# Try to parse the request body to JSON
				try: request_ = json.loads(request.body)
				except: request_ = None

				# Check to see if the user has permissions for the view
				if request.user.has_perm(required_permission):
					return protected_view(request, *args, **kwargs)

				# Check action signature
				if request_:

					# Retrieve access ID from request, try to retrieve 
					# secret key, compare signatures to ensure request
					# is from a trusted source
					access_id = request_.get(guru_auth.ACCESS_ID, None)
					if access_id is not None:
						
						# Check signature
						try:
							api_client = False
							api_access = ApiAccess.objects.get(access_id=access_id)
							api_client = guru_auth.check_signature(
								str(api_access.secret_key), request_)
							if api_client: return view(request, *args, **kwargs)

						# API key does not exist
						except ApiAccess.DoesNotExist: return permission_denied(request)
						
						# Error while checking the signature
						except: return bad_request(request)

					# No valid API access key, deny request
					else: return permission_denied(request)
				
				else: return bad_request(request)

			return permission_denied(request)

		return wraps(view)(_view)

	return decorator