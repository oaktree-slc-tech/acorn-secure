#!/usr/bin/python
import json, sys, random, string, os, datetime, traceback
from functools import wraps

from django.views.defaults import permission_denied, page_not_found, server_error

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
		def _view(request, *args, **kwargs):
			
			render_request = False
			if request.method == 'GET':
				if request.user.has_perm(required_permission):
					return view(request, *args, **kwargs)
				else: return permission_denied(request)
			
			elif request.method == 'POST':

				# Try to parse the request body to JSON
				try: request_ = json.loads(request.body)
				except: request_ = None

				if request_:

					# Retrieve access ID from request, try to retrieve 
					# secret key, compare signatures to ensure request
					# is from a trusted source
					access_id = request_.get(guru_auth.ACCESS_ID, None)
					if access_id is not None:
						try:
							api_access = ApiAccess.objects.get(access_id=access_id)
							print api_access
							print api_access.secret_key
							render_request = guru_auth.check_signature(
								str(api_access.secret_key), request_)
						except:
							traceback.print_exc()
							render_request = False

					# Check permissions of user submitting request
					elif request.user.has_perm(required_permission):
						render_request = True
				
				else: return bad_request(request)

			if render_request: return view(request, *args, **kwargs)

			return permission_denied(request)

		return wraps(view)(_view)

	return decorator