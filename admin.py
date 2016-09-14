import json, sys, traceback, datetime

from django.conf import settings
from django.contrib import admin
from django.conf.urls import patterns, include, url

from .models import ApiAccess


class ApiAccessAdmin(admin.ModelAdmin):
	list_display= ('user', 'access_id', 'ctime')


class ApiAccessTokenAdmin(admin.ModelAdmin):
	list_display = ('user', 'token', 'ctime')

