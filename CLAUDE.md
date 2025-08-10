# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**Guru Secure** - A Django application providing secure API access functionality for Guru Labs websites. This module implements multiple authentication methods including HMAC signatures, access tokens, and encrypted field storage.

## Key Architecture

### Authentication System
The core security is implemented through the `@api_request` decorator in `helpers.py` which supports:
- HMAC-SHA1 signatures for URL and request data
- Access token authentication (URL params, headers, or body)
- Custom authentication callbacks via `AUTH_CALLABLE` setting
- Automatic credential user assignment

### Data Models
- **ApiAccess** (`models.py`): Stores HMAC access_id/secret_key pairs with encrypted secret storage
- **ApiAccessToken** (`models.py`): Simple token-based authentication
- Both inherit from abstract base classes for extensibility

### Encryption Layer
- **Encrypted fields** (`fields.py`): Automatic encryption/decryption for sensitive data
- **Key derivation** (`hkdf.py`): HKDF-based key derivation for Fernet encryption
- Secret keys stored using Fernet encryption with Django's SECRET_KEY

## Commands

```bash
# Install dependencies
pip install -r requirements.txt

# Run the test suite
python manage.py test secure

# Run a specific test
python manage.py test secure.tests.TestClassName

# Create API user with credentials
python manage.py api-user-credentials <username>
```

## Testing Approach

The codebase has comprehensive tests in `tests.py` covering:
- HMAC signature generation and validation
- Access token authentication
- Request tampering detection
- Encrypted field functionality
- Management command operations

## Important Implementation Details

### Adding New Authentication Methods
1. Extend `BaseApiAccess` or `BaseApiToken` in `models.py`
2. Update the `@api_request` decorator in `helpers.py` to handle the new method
3. Add corresponding tests in `tests.py`

### Using the @api_request Decorator
The decorator in `helpers.py` is the main entry point for API security. Key parameters:
- `access_token`: Enable token authentication
- `signature`: Enable HMAC signature validation
- `permission`: Required Django permission
- `set_credential_user`: Auto-assign user from credentials

### Security Constants
Key settings in `apisettings.py`:
- `AUTH_CALLABLE`: Custom authentication function path
- `URL_HMAC_SECRET_KEY`: Override default HMAC key
- `FIELD_ENCRYPTION_KEY`: Override field encryption key

## Dependencies

- Django framework (core dependency)
- cryptography>=2.0.3 (for encryption)
- "Base" application and "guru" package (mentioned in README, external dependencies)

## Integration Notes

This module is designed to be included as a Git submodule in other Guru Labs projects. When integrating:
1. Add to INSTALLED_APPS as 'secure'
2. Configure authentication settings in Django settings
3. Apply migrations for ApiAccess and ApiAccessToken models
4. Use @api_request decorator on views requiring authentication