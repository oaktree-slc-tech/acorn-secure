import os, sys, json, sys, logging

from django.db.utils import IntegrityError
from django.core.management.base import BaseCommand, CommandError
from django.contrib.auth.models import User

from guru.helpers import gsetting
from guru.helpers.utils.object import pick

from ...models import ApiAccess, ApiAccessToken

logger = logging.getLogger(__name__)

# If a user is found, but doesn't match included arguements (be careful of defaults) you will get the following error.
# django.db.utils.IntegrityError: duplicate key value violates unique constraint "auth_user_username_key"
# DETAIL:  Key (username)=(<username>) already exists.


class Command(BaseCommand):
        
    help = '''Create a new user account with the provided details, create API access credentials for access ID
        and secret key (unless the --skip-api-credentials option is used), and output the keys/tokens
        to the terminal. If a user already exists, the method will retrieve the existing user. 
        This method always creates new credentials.
        '''

    def add_arguments(self, parser):
        
        # User account options
        parser.add_argument('username', default=os.environ.get('SECURE_API_USERNAME'),
            type=str, help='Username of the user to retrieve/create. May also be provided as the '
                + 'SECURE_API_USERNAME environment variable.')
        parser.add_argument('--first-name', default=os.environ.get('SECURE_API_FIRST_NAME'),
            type=str, help='First name of the user. May also be provided as the '
                + 'SECURE_API_FIRST_NAME environment variable.',
            dest='first_name')
        parser.add_argument('--last-name', default=os.environ.get('SECURE_API_LAST_NAME'),
            type=str, help='Last name of the user. May also be provided as the '
                + 'SECURE_API_LAST_NAME environment variable.',
            dest='last_name')
        parser.add_argument('--email', default=os.environ.get('SECURE_API_EMAIL'),
            type=str, help='User account email address. May also be provided as the '
                + 'SECURE_API_EMAIL environment variable.',
            dest='email')
        parser.add_argument('--password', default=os.environ.get('SECURE_API_PASSWORD'),
            type=str, help='Password to use for creating a new user. May also be provided as the '
                + 'SECURE_API_PASSWORD environment variable.',
            dest='password')
        parser.add_argument('--staff', default=False, action='store_true',
            help='Should the new user be designated as staff?', dest='is_staff')
        parser.add_argument('--super-user', default=False, action='store_true',
            help='Should the new user be a administrator?', dest='is_superuser')

        # Secure Access API Options: Access ID/Signature
        if gsetting('SECURE_API_ACCESSID_ENABLED'):

            parser.add_argument('--skip-api-credentials', dest='skip_apicred', default=False, action='store_true',
                help='Skips the creation of API credentials for the provided user.')

        # Secure Access API Options: API Token
        if gsetting('SECURE_API_APITOKEN_ENABLED'):

            parser.add_argument('--create-apitoken', default=False, action='store_true',
                help='Create an API token for the user.', dest='create_apitoken')
            parser.add_argument('--apitoken-value', default=os.environ.get('SECURE_API_APITOKEN'),
                help='Value to use for the API token. May also be provided as the '
                    + 'SECURE_API_APITOKEN environment variable.',
                dest='apitoken_value')

        # Output options
        parser.add_argument('--json', action='store_true', help='Output user account details as a JSON string')

    def handle(self, *args, **options):

        # Create (or retrieve user account), update other attributes
        try: 
            user, created = User.objects.get_or_create(username=options.get('username'),
                is_staff=options.get('is_staff'), is_superuser=options.get('is_superuser'))
            for attr, value in pick(options, ('first_name', 'last_name', 'email')).items():        
                setattr(user, attr, value)

        except IntegrityError as err:
            raise CommandError(('Unable to create user "%s". There is already a user by that name '
                + 'and the options you provided conflict. Error: %s.') % (options.get('username'), err))

        if created:

            # Set password for new users
            if options.get('password') is not None:
                user.set_password(options.get('password'))
        
        # Save/update user
        user.save()

        # Create AccessID/Secret
        if gsetting('SECURE_API_ACCESSID_ENABLED') and not options.get('skip_apicred'):
            apikey = ApiAccess(user=user)
            apikey.save()

        # Create API token
        if gsetting('SECURE_API_APITOKEN_ENABLED') and options.get('create_apitoken'):
            tokenopts = { 'user': user }
            if options.get('apitoken_value'):
                tokenopts['token'] = options.get('apitoken_value')

            try: 
                apitoken = ApiAccessToken(**tokenopts)
                apitoken.save()

            except IntegrityError as err:
                logger.info('API token for %s with the provided value already exists.' % user.username)


        # Write account details to stdout as JSON
        if options.get('json'):
            udata = { 'user': { 'username': user.username, 'id': user.pk }}
            
            if gsetting('SECURE_API_ACCESSID_ENABLED') and not options.get('skip_apicred'):
                udata.update(pick(apikey, ('access_id', 'secret_key')))

            if gsetting('SECURE_API_APITOKEN_ENABLED') and options.get('create_apitoken'):
                udata.update(pick(apikey, ('token',)))

            self.stdout.write(json.dumps(udata))
        
        # Write account details to stdout as plain text
        else:
            self.stdout.write(self.style.SUCCESS('User (%s): %s' % (user.pk, user.username)))

            if gsetting('SECURE_API_ACCESSID_ENABLED') and not options.get('skip_apicred'):
                self.stdout.write(
                    'Access ID: %s\nSecret Key: %s' % (apikey.access_id, apikey.secret_key))

            if gsetting('SECURE_API_APITOKEN_ENABLED') and options.get('create_apitoken'):
                self.stdout.write('API Token: %s' % apitoken.token)
