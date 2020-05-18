import json, sys, traceback, datetime

from django.conf import settings
from django.contrib import admin
from django.conf.urls import include, url

from .models import ApiAccess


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


class ApiAccessAdmin(ApiAccessBaseAdmin):
	list_display= ('user', 'access_id', 'ctime')
	readonly_fields = ('access_id', 'secret_key')


class ApiAccessTokenAdmin(ApiAccessBaseAdmin):
	list_display = ('user', 'token', 'ctime')
	existing_readonly_fields = ('suer',)
	readonly_fields = ('token',)
