import random

from django.db import models
from django.contrib.auth.models import User


class ApiAccess(models.Model):
	'''API IDs and Secret Keys for remote client access to RLabs data'''
	
	access_id = models.CharField(max_length=2048, verbose_name='Access ID', primary_key=True,
		help_text='Access ID used for making secure API requests')
	secret_key = models.CharField(max_length=2048, verbose_name='Secret Key',
		help_text='Secret key used to sign API requests')
	ctime = models.DateTimeField(auto_now=True, verbose_name="Created")
	user = models.ForeignKey(User, related_name='api')

	class Meta:
		verbose_name = 'API Access'
		verbose_name_plural = 'Access IDs/Secret Keys'

	def __unicode__(self):
		return ' : '.join((unicode(self.user), self.access_id))