import json, sys, traceback, datetime

from django.conf import settings
from django.contrib import admin
from django.conf.urls import include
from django.urls import re_path
from django.utils.safestring import mark_safe

from .models import ApiAccess
from .helpers import masked_value


class ApiAccessBaseAdmin(admin.ModelAdmin):
	'''	Admin instance which automates the creation of read-only API credentials.
		Once the credentilas have been created, they cannot be modified.
	'''
	existing_readonly_fields = ('user',)

	def get_readonly_fields(self, request, obj=None, **kwargs):
		readonly_fields = super(ApiAccessBaseAdmin, self).get_readonly_fields(request, obj=obj, **kwargs)
		if obj:
			readonly_fields = tuple(readonly_fields)+tuple(self.existing_readonly_fields)

		return readonly_fields

	def admin_masked_value(self, val, visible_digits=4):
		''' Create a version of the provided string that masks all but the specified number of digits
		'''
		return masked_value(val, visible_digits=visible_digits, sep='&mdash;', ellip='&hellip;')


class ApiAccessAdmin(ApiAccessBaseAdmin):
	list_display= ('user', 'admin_masked_access_id', 'ctime')
	readonly_fields = ('access_id', 'secret_key')

	def admin_masked_access_id(self, obj):
		'''	Create a masked version of the Access ID to show in the admin
		'''
		return self.admin_masked_value(obj.access_id)
	admin_masked_access_id.short_description = 'Access ID'


class ApiAccessTokenAdmin(ApiAccessBaseAdmin):
	list_display = ('user', 'admin_masked_token', 'ctime')
	existing_readonly_fields = ('user',)
	readonly_fields = ('token',)

	def admin_masked_token(self, obj):
		'''	Create a masked version of the Access Token to show in the admin
		'''
		return self.admin_masked_value(obj.token)
	admin_masked_token.short_description = 'Access Token'
