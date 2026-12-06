"""Test-only URLconf: the real API plus probe views that exercise the foundation."""

from django.urls import path
from rest_framework import serializers, viewsets
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.routers import SimpleRouter
from rest_framework.views import APIView

from apps.assessment.models import Grade
from apps.rbac.permissions import IsActiveUser, ScopedQuerysetMixin
from config.urls import urlpatterns as real_urlpatterns


class UndeclaredView(APIView):
    """Forgets required_permissions: must be denied (deny by default)."""

    def get(self, request):
        return Response({"ok": True})


class PublicPostView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        return Response({"ok": True, "keys": sorted(request.data)})


class SelfView(APIView):
    permission_classes = [IsActiveUser]

    def get(self, request):
        return Response({"id": str(request.user.pk)})


class GucView(APIView):
    """Echoes the RLS GUC as seen by the view's DB connection."""

    permission_classes = [IsActiveUser]

    def get(self, request):
        from django.db import connection

        if connection.vendor != "postgresql":
            return Response({"guc": None})
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('app.current_user_id', true)")
            return Response({"guc": cursor.fetchone()[0]})


class AnonGucView(GucView):
    """Same probe for anonymous callers: a persistent connection must not carry an earlier user's GUC."""

    permission_classes = [AllowAny]


class GucThenBoomView(APIView):
    """Reads the GUC (must be set), then crashes: the 500 path must not leave the user on the connection."""

    permission_classes = [IsActiveUser]

    def get(self, request):
        from django.db import connection

        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('app.current_user_id', true)")
            assert cursor.fetchone()[0]
        raise RuntimeError("boom")


class SwallowedDbErrorView(APIView):
    """Swallows a DB error inside ATOMIC_REQUESTS, leaving the request transaction aborted."""

    permission_classes = [AllowAny]

    def get(self, request):
        from django.db import connection

        with connection.cursor() as cursor:
            try:
                cursor.execute("SELECT 1/0")
            except Exception:  # noqa: BLE001, S110 - the point of the probe
                pass
        return Response({"ok": True})


class ScopeDenyView(APIView):
    """Simulates a create-time scope refusal (rbac.services.require -> Django PermissionDenied)."""

    permission_classes = [IsActiveUser]

    def post(self, request):
        from django.core.exceptions import PermissionDenied

        raise PermissionDenied("assignment.manage")


class AuditedDenyView(APIView):
    """A view that audits its own refusal before raising: must produce exactly one audit row."""

    permission_classes = [IsActiveUser]

    def post(self, request):
        from rest_framework.exceptions import PermissionDenied

        from apps.audit.services import Outcome, record

        record("probe.denied", request=request, outcome=Outcome.DENIED)
        raise PermissionDenied()


class GradeSerializer(serializers.ModelSerializer):
    class Meta:
        model = Grade
        fields = ["id", "score", "status"]


class GradeProbeViewSet(ScopedQuerysetMixin, viewsets.ReadOnlyModelViewSet):
    queryset = Grade.objects.order_by("created_at")
    serializer_class = GradeSerializer
    required_permissions = {"list": ("grade.view", "grade.view_own"), "retrieve": ("grade.view", "grade.view_own")}


class BoomView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        raise RuntimeError("secret internal detail password=hunter2")


router = SimpleRouter()
router.register("probe/grades", GradeProbeViewSet, basename="probe-grades")

urlpatterns = real_urlpatterns + [
    path("probe/undeclared/", UndeclaredView.as_view()),
    path("probe/public-post/", PublicPostView.as_view()),
    path("probe/self/", SelfView.as_view()),
    path("probe/boom/", BoomView.as_view()),
    path("probe/guc/", GucView.as_view()),
    path("probe/guc-anon/", AnonGucView.as_view()),
    path("probe/guc-boom/", GucThenBoomView.as_view()),
    path("probe/db-error/", SwallowedDbErrorView.as_view()),
    path("probe/scope-deny/", ScopeDenyView.as_view()),
    path("probe/audited-deny/", AuditedDenyView.as_view()),
] + router.urls

from config.urls import handler400, handler403, handler404, handler500  # noqa: E402,F401
