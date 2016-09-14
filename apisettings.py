# API Request Codes
API_INVALID_ACCESS_ID = 'invalid-access-id'
API_INVALID_ACCESS_TOKEN = 'invalid-access-token'
API_INVALID_URL_SIG = 'url-signature-does-not-match'
API_INVALID_DATA_SIG = 'data-signature-does-not-match'
API_ACCESS_DENIED = 'access-denied'


# API Request Errors
API_ERROR_INVALID_ACCESS_ID = 'The access ID you provided does not exist in our records.'
API_ERROR_INVALID_URL_SIG = '''The request URL signature we calculated does not match the signature you provied.
	Please check that the secret key and signing method match that provided in your request.
'''.replace('\t', '').replace('\n', '')
API_ERROR_INVALID_DATA_SIG = '''The request data signature we calculated does not match the signature you provied.
	Please check that the secret key and signing method match that provided in your request.
'''.replace('\t', '').replace('\n', '')
API_ERROR_INVALID_ACCESS_TOKEN = 'The access token provided does not exist in our records'
API_ERROR_ACCESS_DENIED = 'Access Denied'


# Query Parameters
API_ACCESS_ID_QUERY_PARAM = 'AccessID'
API_ACCESS_TOKEN_QUERY_PARAM = 'AccessToken'
