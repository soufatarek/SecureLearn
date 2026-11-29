from django.core.management.base import BaseCommand
from django.db import transaction

from apps.audit.services import record
from apps.rbac.catalogue import sync_catalogue
from apps.rbac.models import Permission, Role, RolePermission


class Command(BaseCommand):
    help = "Make roles/permissions/role_permissions match apps.rbac.catalogue (idempotent)."

    @transaction.atomic
    def handle(self, *args, **options):
        stats = sync_catalogue(Role, Permission, RolePermission)
        record("rbac.catalogue_sync", actor_role="SYSTEM", object_type="catalogue")
        self.stdout.write(self.style.SUCCESS(f"RBAC catalogue synced: {stats}"))
