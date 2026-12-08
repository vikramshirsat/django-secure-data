from django.core.management.base import BaseCommand

from secure_fields import crypto


class Command(BaseCommand):
    help = "Print a new random 256-bit key (URL-safe base64)."
    requires_system_checks = []  # must work before any key exists

    def add_arguments(self, parser):
        parser.add_argument("--count", type=int, default=1, help="How many keys.")

    def handle(self, *args, **options):
        for _ in range(max(1, options["count"])):
            self.stdout.write(crypto.generate_key())
