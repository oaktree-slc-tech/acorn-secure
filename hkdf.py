import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, MultiFernet

from django.utils.encoding import force_bytes

from guru.helpers import gsetting
from guru.helpers.utils import secure as secure_utils


SECURE_BACKEND = default_backend()
HKDF_INFO = gsetting('SECURE_FERNET_INFO', 'django-fernet-fields').encode('utf-8')

# Use a reproducible key defintion rather than a rangdom salt
HKDF_SALT = gsetting('SECURE_FERNET_HKDF_SALT', 'django-fernet-fields-hkdf-salt').encode('utf-8')


def default_keys():
	'''	Retrieve the default Fernet encryption keys for the application

		@input keys (iterable): Override iterable of keys to 
	'''
	keys = gsetting('FERNET_KEYS')
	if keys is None:
		keys = [gsetting('SECRET_KEY')]
	
	return keys


def default_fernet_keys(keys=None):
	'''	Initialize keys array based on settings (controlled by FERNET_USER_HKDF)
		setting of the application.
	'''
	keys = keys or default_keys()
	if gsetting('FERNET_USE_HKDF', True):
		return [derive_fernet_key(k) for k in keys]
	
	return keys


def _init_fernet_encryption(fernet_keys):
	'''	Initialize Fernet encrpytion instance

		@returns Fernet or NultiFernet
	'''
	return secure_utils._init_fernet_encryption(fernet_keys)


def derive_fernet_key(input_key, hkdf_salt=HKDF_SALT, hkdf_backend=SECURE_BACKEND, hkdf_info=HKDF_INFO, **kwargs):
	"""	Create a 32-bit b64-encoded Fernet key from the provided input key.
	"""
	return secure_utils.derive_fernet_key(input_key, hkdf_salt, hkdf_info, hkdf_backend=hkdf_backend,
		**kwargs)