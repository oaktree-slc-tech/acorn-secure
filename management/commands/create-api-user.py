import sys

from django.core.management.base import BaseCommand

from guru.helpers import create_token
from secure.models import ApiAccess
from guru.helpers.user import create_testuser

class Command(BaseCommand):
        help = 'Creates a new user, and assigns them an access id and secret key, printed to stdout.'

        def add_arguments(self, parser):
                parser.add_argument('username', type=str)
                parser.add_argument('email', type=str)
                parser.add_argument('password', type=str)
                parser.add_argument('--json', action='store_true')

        def handle(self, *args, **options):

                # execute function to give user api access.
                access_id = create_token(50)
                secret_key = create_token(50)

                output = create_testuser(
                        username=options['username'], password=options['password'], email=options['email'], staff=True, suser=True),

                #this return when create_testuser is given a password is weird...
                user, password = output[0]

                ApiAccess.objects.create(
                        user=user, access_id=access_id, secret_key=secret_key)

                # output access id and secret key, checking if --json is used or not

                if options['json']:
                        self.stdout.write( '{"access_id": "' + access_id + '", "secret_key": "' + secret_key + '"}' )

                else:
                        self.stdout.write(self.style.SUCCESS('Access ID: ' + access_id + '\nSecret Key: ' + secret_key))

