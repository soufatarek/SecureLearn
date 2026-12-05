"""Load-test students (M09-03, WP5). Demo-gated. Run seed_demo first: the students enrol in its offerings.

Creates loadtest-0001..N@loadtest.securelearn.invalid, ACTIVE, with a STUDENT grant, enrolled in the demo
offerings, and an UNUSABLE password: they can never sign in by password. Their sessions are minted by
``mint_loadtest_sessions``. Idempotent.
"""

from django.core.management.base import BaseCommand, CommandError

from apps.academics.models import CourseOffering, Enrolment
from apps.accounts.models import User
from apps.core.demo_guard import require_demo_tools
from apps.rbac.models import ScopeType
from apps.rbac.services import grant_role

DOMAIN = "loadtest.securelearn.invalid"
MAX_STUDENTS = 2000


def loadtest_email(n: int) -> str:
    return f"loadtest-{n:04d}@{DOMAIN}"


class Command(BaseCommand):
    help = "Create load-test students (demo-gated): --students N (default 500)"

    def add_arguments(self, parser):
        parser.add_argument("--students", type=int, default=500)

    def handle(self, *args, **opts):
        require_demo_tools()
        count = opts["students"]
        if not 1 <= count <= MAX_STUDENTS:
            raise CommandError(f"--students must be between 1 and {MAX_STUDENTS}")
        offerings = list(CourseOffering.objects.filter(course__code__in=["CS101", "MA101"], term__is_current=True))
        registrar = User.objects.filter(email="registrar@demo.securelearn.invalid").first()
        if len(offerings) < 2 or registrar is None:
            raise CommandError("Demo offerings not found: run seed_demo first.")
        created = 0
        for n in range(1, count + 1):
            user = User.objects.filter(email=loadtest_email(n)).first()
            if user is None:
                user = User.objects.create_user(email=loadtest_email(n), password=None, full_name=f"Load Test {n:04d}")
                created += 1
            if not user.role_grants.filter(role__code="STUDENT").exists():
                grant_role(user=user, role_code="STUDENT", scope_type=ScopeType.UNIVERSITY, granted_by=registrar)
            for offering in offerings:
                Enrolment.objects.get_or_create(user=user, offering=offering)
        self.stdout.write(self.style.SUCCESS(f"{count} load-test students ready ({created} new)."))
