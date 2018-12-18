import sys
import json

from django.core.management.base import BaseCommand
from django.contrib.auth.models import User

from guru.helpers.utils.object import pick
from secure.models import ApiAccess

# If a user is found, but doesn't match included arguements (be careful of defaults) you will get the following error.
# django.db.utils.IntegrityError: duplicate key value violates unique constraint "auth_user_username_key"
# DETAIL:  Key (username)=(<username>) already exists.

class Command(BaseCommand):
        help = 'Finds or creates a new user, and assigns them an access id and secret key, printed to stdout.'

        def add_arguments(self, parser):
                parser.add_argument('username', type=str, help='name of the user to retrieve or create')
                parser.add_argument('--first-name', type=str, help='first name of the user')
                parser.add_argument('--last-name', type=str, help='last name of the user')
                parser.add_argument('--email', type=str, help='email to pass in when creating a user')
                parser.add_argument('--password', type=str, help='password for creating a new user')
                parser.add_argument('--staff', type=bool, help='should the user have staff priviliges (bool)', dest='is_staff')
                parser.add_argument('--super-user', type=bool, help='should the user have super user priviliges (bool)', dest='is_superuser')
                parser.add_argument('--json', action='store_true', help='write output in json instead of plaintext')

        def handle(self, *args, **options):

                # execute function to give user api access.

                passkwargs = {}
                
                # argparse turns any - into _

                myuser, created = User.objects.get_or_create(
                        username=options['username'], **pick(options, ('first_name', 'last_name', 'email', 'is_staff', 'is_superuser')))

                if created:
                        if options.get('password') is not None:
                                myuser.set_password(options.get('password'))
                        myuser.save()

                apikey = ApiAccess(user=myuser)
                apikey.save()

                # output access id and secret key, checking if --json is used or not

                if options.get('json'):
                        self.stdout.write(json.dumps({
                                'user': { 'username': options['username'], 'id': myuser.pk },
                                'access_id': apikey.access_id, 'secret_key': apikey.secret_key,
                                }))
                else:
                        self.stdout.write(self.style.SUCCESS('Access ID: ' + apikey.access_id + '\nSecret Key: ' + apikey.secret_key))

