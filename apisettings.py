# API Request Codes
API_INVALID_ACCESS_ID = 'invalid-access-id'
API_INVALID_ACCESS_TOKEN = 'invalid-access-token'
API_INVALID_CREDENTIALS = 'invalid-credentials'
API_INVALID_URL_SIG = 'url-signature-does-not-match'
API_INVALID_DATA_SIG = 'data-signature-does-not-match'
API_ACCESS_DENIED = 'access-denied'


# API Request Errors
API_ERROR_MISSING_CREDENTIALS = 'Invalid or missing credentials'
API_ERROR_INVALID_ACCESS_ID = 'The access ID you provided does not exist in our records.'
API_ERROR_INVALID_URL_SIG = '''The request URL signature we calculated does not match the signature you provided. 
	Please check that the secret key and signing method match that provided in your request.
'''.replace('\t', '').replace('\n', '')
API_ERROR_INVALID_DATA_SIG = '''The request data signature we calculated does not match the signature you provided. 
	Please check that the secret key and signing method match that provided in your request.
'''.replace('\t', '').replace('\n', '')
API_ERROR_INVALID_ACCESS_TOKEN = 'The access token provided does not exist in our records'
API_ERROR_ACCESS_DENIED = 'Access Denied'
API_ERROR_ACCESS_ID_ACCESS_TOKEN = 'Invalid access credentials, the request contains both an access ID and access token. Requests should contain an access ID/signature or an access token.'
API_ERROR_ACCESS_ID_URL_ACCESS_ID_HEADER = 'Invalid access credentials, the request contains access ID and signature components in both the URL and attached to the request as headers. Only one set of credentials should be attached to the request.'
API_ERROR_ACCESS_TOKEN_URL_ACCESS_TOKEN_HEADER = 'Invalid access credentials, the request contains access tokens in both the URL and attached to the request as headers. Only one set of credentials should be attached to the request.'


# Query Parameters
API_ACCESS_ID_QUERY_PARAM = 'AccessID'
API_ACCESS_TOKEN_QUERY_PARAM = 'AccessToken'


# Access Token and Access ID Defaults
API_ACCESS_ID_LENGTH = 20
API_ACCESS_SECRET_KEY_LENGTH = 50
API_ACCESS_TOKEN_LENGTH = API_ACCESS_SECRET_KEY_LENGTH