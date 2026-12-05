"""Read-only audit viewer (WP6). See docs/SPEC.md section 8.8.

There are deliberately no write routes: the log is written only by apps.audit.services.record().
Every search and verification is itself audited, so the auditors' own reads are accountable.
"""

from __future__ import annotations

from django.conf import settings
from django.db.models import Q
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.pagination import DefaultPagination

from . import dashboard
from .models import AuditLog, Outcome
from .serializers import AuditFilterSerializer, AuditLogSerializer
from .services import record, verify_chain


def _base_queryset():
    return AuditLog.objects.using(settings.AUDIT_DB_ALIAS).order_by("-id")


def _apply_filters(qs, params):
    f = AuditFilterSerializer(data=params)
    f.is_valid(raise_exception=True)
    v = f.validated_data
    if "actor" in v:
        qs = qs.filter(actor_id=v["actor"])
    if "action" in v:
        qs = qs.filter(action__startswith=v["action"])
    if "outcome" in v:
        qs = qs.filter(outcome=v["outcome"])
    if "object_type" in v:
        qs = qs.filter(object_type=v["object_type"])
    if "object_id" in v:
        qs = qs.filter(object_id=v["object_id"])
    if "from" in v:
        qs = qs.filter(ts__gte=v["from"])
    if "to" in v:
        qs = qs.filter(ts__lte=v["to"])
    return qs


class _AuditListView(APIView):
    paginated = True
    # Derived from the filter serializer so the two cannot drift ("from_" is public as "from").
    allowed_query_params = tuple("from" if name == "from_" else name for name in AuditFilterSerializer().fields)
    required_permissions = {"GET": "audit.view"}
    search_action = "audit.search"
    object_type = "audit_log"

    def base(self):
        return _base_queryset()

    def get(self, request):
        filters = {k: v for k, v in request.query_params.items() if k not in ("page", "page_size")}
        qs = _apply_filters(self.base(), filters)
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        data = AuditLogSerializer(page, many=True).data  # evaluated before the audit row is written
        record(self.search_action, request=request, object_type=self.object_type)
        return paginator.get_paginated_response(data)


class AuditLogListView(_AuditListView):
    pass


class SecurityEventListView(_AuditListView):
    search_action = "audit.search"
    object_type = "security_events"

    def base(self):
        return _base_queryset().filter(Q(outcome__in=[Outcome.DENIED, Outcome.ERROR]) | Q(action__startswith="auth."))


class SecurityDashboardView(APIView):
    """CISO dashboard (D38): aggregates only, no personal data. Uses the existing audit.view permission."""

    allowed_query_params = ("hours",)
    required_permissions = {"GET": "audit.view"}

    def get(self, request):
        raw = request.query_params.get("hours", str(dashboard.DEFAULT_WINDOW))
        if not raw.isdigit() or int(raw) not in dashboard.ALLOWED_WINDOWS:
            raise ValidationError({"hours": [f"Must be one of {', '.join(map(str, dashboard.ALLOWED_WINDOWS))}."]})
        data = dashboard.build(int(raw))
        record("audit.dashboard.view", request=request, object_type="security_dashboard")
        return Response(data)


class VerifyChainView(APIView):
    required_permissions = {"POST": "audit.verify"}

    def post(self, request):
        ok, first_bad_id, rows_checked = verify_chain()
        record("audit.verify", request=request, object_type="audit_log",
               outcome=Outcome.SUCCESS if ok else Outcome.ERROR)
        return Response({"ok": ok, "first_bad_id": first_bad_id, "rows_checked": rows_checked})
