import random

from django.db import models
from django.contrib.auth.models import User


class ApiAccess(models.Model):
	'''API IDs and Secret Keys for remote client access to RLabs data'''
	
	ctime = models.DateTimeField(auto_now=True)
	user = models.ForeignKey('User')
	access_id = models.CharField(max_length=2048, blank=True, null=True,
        verbose_name='Access ID',
        help_text='Identification string used for remotely accessing RLabs data')
	secret_key = models.CharField(max_length=2048, blank=True, null=True,
        verbose_name='Secret Key',
        help_text='Secret key used to sign API requests.')
