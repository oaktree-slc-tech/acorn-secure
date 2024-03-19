'''	API views for working with secure access credentials
'''
from guru.views import GuruApiObjectManagementView, GuruApiRestView


class UserCredentialMixin(object):
	'''	Mixin class which provides an object manager that filters by credentials
		by the request user.
	'''
	def getUser(self, *args, **kwargs):
		'''	Retrieve user instance
		'''
		request = kwargs.get('request') or self.request

		# Ensure that the request includes a user
		if not getattr(request, 'user', None):
			raise ValueError('Unable to retrieve API access credentials, invalid user.')

		return request.user

	def getObjectManager(self, *args, **kwargs):
		''' Filter the credentials by the active user
		'''
		return super().getObjectManager(*args, **kwargs).filter(user=self.getUser(*args, **kwargs))


class UserCredentialManagementView(UserCredentialMixin, GuruApiObjectManagementView):
	'''	API view to be used for managing user access credentials
	'''
	def setCredentialUser(self, forminstance, *args, request=None, **kwargs):
		'''	Add the user instance for the credential
		'''
		# Set the credential user to be the same as the request user (prevents unauthorized users from modifying credentials
		# not associated with their account)
		forminstance.instance.user = self.getUser(request=request, **kwargs)


	def saveObjectData(self, request, forminstance, *args, **kwargs):
		'''	Save object data (via form instance) and perform any additional processing
			
			@input request (WSGI request object)
			@input forminstance (Django form): Django form instance to be saved
			@input vargs (tuple): Tuple of the view arguments
			@input vkwargs (kwargs): Tuple of the view keyword arguments
			
			@returns model instance
		'''
		# For existing credential instances, ensure that the user is the same as the request user
		if forminstance.instance.pk and not forminstance.instance.user.pk == request.user.pk:
			raise ValueError('Unable to save credential. Credential user (id=%s username=%s) does not match request user.'
				% (forminstance.instance.user.pk, forminstance.instance.user.username))

		# Save object instance (via form)
		self.setCredentialUser(forminstance, request=request, **kwargs)
		return super().saveObjectData(request, forminstance, *args, **kwargs)


class UserCredentialRestView(UserCredentialMixin, GuruApiRestView):
	'''	API REST view which can be used to update user access credentials
	'''
	