"""RBAC tables: roles, permissions, role_permissions, user_roles. FROZEN (see SPEC change control).

Roles and permissions are seeded from apps.rbac.catalogue (data migration 0002 and
``manage.py sync_rbac``). Grants are never deleted: revocation sets valid_to.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.models import TimeStampedModel, UUIDModel, enum_check


class RoleCode(models.TextChoices):
    STUDENT = "STUDENT"
    INSTRUCTOR = "INSTRUCTOR"
    HOD = "HOD"
    REGISTRAR = "REGISTRAR"
    AUDITOR = "AUDITOR"
    SYSADMIN = "SYSADMIN"


class ScopeType(models.TextChoices):
    UNIVERSITY = "UNIVERSITY"
    FACULTY = "FACULTY"  # scope_id -> faculties.id
    DEPARTMENT = "DEPARTMENT"  # scope_id -> departments.id
    COURSE = "COURSE"  # scope_id -> course_offerings.id (a course run in one term/section)


class Role(UUIDModel):
    code = models.CharField(max_length=32, unique=True, choices=RoleCode.choices)
    name = models.TextField()
    is_system = models.BooleanField(default=True)

    class Meta:
        db_table = "roles"
        constraints = [enum_check("code", RoleCode, "roles_code_valid")]

    def __str__(self) -> str:
        return self.code


class Permission(UUIDModel):
    code = models.CharField(max_length=64, unique=True)  # "<resource>.<action>", e.g. grade.publish
    resource = models.CharField(max_length=32)
    action = models.CharField(max_length=32)

    class Meta:
        db_table = "permissions"

    def __str__(self) -> str:
        return self.code


class RolePermission(TimeStampedModel):
    pk = models.CompositePrimaryKey("role", "permission")
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.ForeignKey(Permission, on_delete=models.CASCADE, related_name="role_permissions")

    class Meta:
        db_table = "role_permissions"


class UserRole(UUIDModel):
    """A scoped, optionally time-limited role grant.

    granted_by is NULL only for the bootstrap SYSADMIN grant made by
    ``manage.py bootstrap_sysadmin`` (audited). Otherwise granted_by <> user_id (DB CHECK).
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="role_grants")
    role = models.ForeignKey(Role, on_delete=models.PROTECT, related_name="grants")
    scope_type = models.CharField(max_length=16, choices=ScopeType.choices)
    scope_id = models.UUIDField(null=True, blank=True)
    granted_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                   related_name="grants_made", db_column="granted_by")
    valid_from = models.DateTimeField(default=timezone.now)
    valid_to = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "user_roles"
        indexes = [models.Index(fields=["user", "valid_to"], name="user_roles_user_validity_idx")]
        constraints = [
            enum_check("scope_type", ScopeType, "user_roles_scope_type_valid"),
            models.CheckConstraint(condition=~models.Q(granted_by=models.F("user")),
                                   name="user_roles_granted_by_not_self"),
            models.CheckConstraint(
                condition=(models.Q(scope_type=ScopeType.UNIVERSITY, scope_id__isnull=True)
                           | (~models.Q(scope_type=ScopeType.UNIVERSITY) & models.Q(scope_id__isnull=False))),
                name="user_roles_scope_id_matches_type",
            ),
            models.CheckConstraint(
                condition=models.Q(valid_to__isnull=True) | models.Q(valid_to__gt=models.F("valid_from")),
                name="user_roles_valid_to_after_from",
            ),
        ]

    def is_active_at(self, when=None) -> bool:
        when = when or timezone.now()
        return self.valid_from <= when and (self.valid_to is None or self.valid_to > when)
