import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, MultiFernet

from django.utils.encoding import force_bytes

from guru.helpers import gsetting

backend = default_backend()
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
	if len(fernet_keys) == 1:
		return Fernet(fernet_keys[0])
	
	return MultiFernet([Fernet(k) for k in fernet_keys])


def derive_fernet_key(input_key, algorithm=hashes.SHA256, algorithm_kwargs=None,
		hkdf_salt=HKDF_SALT, hkdf_backend=backend, hkdf_info=HKDF_INFO, hkdf_length=32):
	"""	Create a 32-bit b64-encoded Fernet key from the provided input key.
	"""
	_algorithm = algorithm(**(algorithm_kwargs or {}))

	hkdf = HKDF(
		algorithm=_algorithm,
		length=hkdf_length,
		salt=hkdf_salt,
		info=hkdf_info,
		backend=hkdf_backend,
	)
	
	return base64.urlsafe_b64encode(hkdf.derive(force_bytes(input_key)))
