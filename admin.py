import json, sys, traceback, datetime

from django.conf import settings
from django.contrib import admin
from django.conf.urls import include, url

from .models import ApiAccess


class ApiAccessAdmin(admin.ModelAdmin):
	list_display= ('user', 'access_id', 'ctime')
	existing_readonly_fields = ('user',)
	readonly_fields = ('access_id', 'secret_key')

	def get_readonly_fields(self, request, obj=None, **kwargs):
		readonly_fields = super(ApiAccessAdmin, self).get_readonly_fields(request, obj=obj, **kwargs)
		if obj:
			readonly_fields = tuple(readonly_fields)+tuple(self.existing_readonly_fields)

		return readonly_fields


class ApiAccessTokenAdmin(admin.ModelAdmin):
	list_display = ('user', 'token', 'ctime')
