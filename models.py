import random, six, string

from django.db import models
from django.contrib.auth import get_user_model

from guru.helpers import create_token

from .fields import EncryptedCharField


API_ACCESS_ID_LENGTH = 64
API_ACCESS_TOKEN_LENGTH = 64
API_ACCESS_SECRET_LENGTH = 128


class BaseApiAccess(models.Model):
	'''	API access model providing access_id and secret_key fields. API access models
		form the foundation of the Guru Labs secure access API and provide a way to validate
		request data via HMAC-SHA1 signatures.
	'''
	access_id = models.CharField(max_length=2048, verbose_name='Access ID', primary_key=True, editable=False,
		help_text='Access ID used for making secure API requests.')
	secret_key = EncryptedCharField(max_length=2048, verbose_name='Secret Key', editable=False,
		help_text='Secret key used to sign API requests.')
	ctime = models.DateTimeField(auto_now=True, verbose_name="Created", editable=False)
	user = models.ForeignKey(get_user_model(), related_name='api', on_delete=models.CASCADE)

	class Meta:
		abstract = True

	def __unicode__(self):
		return ' : '.join((self.user.username, self.access_id))


class BaseApiToken(models.Model):
	'''	API access model providing a "token" field. API tokens can be selectively used to allow
		access to Guru Labs resources by outside resources. When attached as a request header,
		token request bypass the traditional Django authentication mechanisms.
	'''
	token = models.CharField(max_length=2048, verbose_name='Access Token', primary_key=True, editable=False,
		help_text='API Access Token. This value should be kept secret as it can be used to access this website with your account.')
	ctime = models.DateTimeField(auto_now=True, verbose_name='Created', editable=False)
	user = models.ForeignKey(get_user_model(), related_name='api_tokens', on_delete=models.CASCADE)

	class Meta:
		abstract = True


class ApiAccess(BaseApiAccess):
	'''	API IDs and Secret Keys for remote client access to Guru Labs data
	'''
	token_chars = string.ascii_letters+string.digits
	access_id_length = API_ACCESS_ID_LENGTH
	secret_key_length = API_ACCESS_SECRET_LENGTH	

	class Meta:
		verbose_name = 'API Access'
		verbose_name_plural = 'Access IDs/Secret Keys'
		app_label = 'secure'

	def __unicode__(self):
		return ' : '.join((self.user.username, six.text_type(self.access_id)))

	def save(self, *args, **kwargs):
		'''	Save API Access credentials. Generates an access ID and secret key if one
			is not already set.
		'''
		if not getattr(self, 'access_id', None):
			self.access_id = create_token(self.access_id_length, self.token_chars)
		if not getattr(self, 'secret_key', None):
			self.secret_key = create_token(self.secret_key_length, self.token_chars)

		return super(ApiAccess, self).save(*args, **kwargs)


class ApiAccessToken(BaseApiToken):
	'''	API tokens for remote client access to Guru Labs data
	'''
	token_chars = string.ascii_letters+string.digits
	access_token_length = API_ACCESS_TOKEN_LENGTH

	class Meta:
		verbose_name = 'API Access Token'
		verbose_name_plural = 'API Access Tokens'
		app_label = 'secure'

	def __unicode__(self):
		return ': '.join((self.user.username, six.text_type(self.token)))

	def save(self, *args, **kwargs):
		if not getattr(self, 'token', None):
			self.token = create_token(self.access_token_length, self.token_chars)

		return super(ApiAccessToken, self).save(*args, **kwargs)
		