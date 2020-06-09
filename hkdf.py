import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, MultiFernet

from django.utils.encoding import force_bytes

from guru.helpers import gsetting

backend = default_backend()
info = b'django-fernet-fields'
# We need reproducible key derivation, so we can't use a random salt
salt = b'django-fernet-fields-hkdf-salt'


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


def derive_fernet_key(input_key):
	"""Derive a 32-bit b64-encoded Fernet key from arbitrary input key."""
	hkdf = HKDF(
		algorithm=hashes.SHA256(),
		length=32,
		salt=salt,
		info=info,
		backend=backend,
	)
	return base64.urlsafe_b64encode(hkdf.derive(force_bytes(input_key)))
