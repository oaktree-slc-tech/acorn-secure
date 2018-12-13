import sys

from django.core.management.base import BaseCommand
from django.contrib.auth.models import User

from guru.helpers import create_token
from secure.models import ApiAccess

class Command(BaseCommand):
        help = 'Finds or creates a new user, and assigns them an access id and secret key, printed to stdout.'

        def add_arguments(self, parser):
                parser.add_argument('username', type=str, help='name of the user to retrieve or create')
                parser.add_argument('--fname', type=str, help='first name of the user')
                parser.add_argument('--lname', type=str, help='last name of the user')
                parser.add_argument('--email', type=str, help='email to pass in when creating a user')
                parser.add_argument('--password', type=str, help='password for creating a new user')
                parser.add_argument('--staff', type=bool, help='should the user have staff priviliges (bool)')
                parser.add_argument('--suser', type=bool, help='should the user have super user priviliges (bool)')
                parser.add_argument('--json', action='store_true', help='write output in json instead of plaintext')

        def handle(self, *args, **options):

                # execute function to give user api access.

                passkwargs = {}
                
                if options['fname'] is not None:
                        passkwargs['first_name'] = options['fname']

                if options['lname'] is not None: 
                        passkwargs['last_name'] = options['lname']

                if options['email'] is not None:
                        passkwargs['email'] = options['email']

                if options['staff'] is not None:
                        passkwargs['is_staff'] = options['staff']

                if options['suser'] is not None:
                        passkwargs['is_superuser'] = options['suser']

                myuser, created = User.objects.get_or_create(
                        username=options['username'], **passkwargs)

                if created:
                        if options['password'] is not None:
                                myuser.set_password(options['password'])
                        myuser.save()

                access_id = create_token(50)
                secret_key = create_token(50)

                ApiAccess.objects.create(
                        user=myuser, access_id=access_id, secret_key=secret_key)

                # output access id and secret key, checking if --json is used or not

                if options['json']:
                        self.stdout.write( '{"username": "' + options['username'] + 
                                '", "pk": "' + str(myuser.pk) +
                                '", "access_id": "' + access_id + 
                                '", "secret_key": "' + secret_key + '"}' )

                else:
                        self.stdout.write(self.style.SUCCESS('Access ID: ' + access_id + '\nSecret Key: ' + secret_key))

