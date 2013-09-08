#!/usr/bin/python
import json, sys, random, string, os, datetime
from functools import wraps

from .models import ApiAccess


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
					secret_key = settings.API_ACCESS.get(access_id, None)
					if access_id is not None and secret_key is not None:
						try: render_request = guru_auth.check_signature(
								secret_key, request_)
						except: render_request = False

					# Check permissions of user submitting request
					elif request.user.has_perm(required_permission):
						render_request = True
				
				else: return bad_request(request)

			if render_request: return view(request, *args, **kwargs)

			return permission_denied(request)

		return wraps(view)(_view)

	return decorator