"""privacy API (WP6). See docs/SPEC.md section 8.7."""

from __future__ import annotations

from django.conf import settings
from django.shortcuts import get_object_or_404
from rest_framework.exceptions import NotFound
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import Consent, ConsentPurpose
from apps.accounts.serializers import ReauthSerializer
from apps.accounts.services import auth as auth_service
from apps.accounts.throttles import ClientIPScopedRateThrottle
from apps.accounts.views import SelfAuthView
from apps.audit.services import Outcome, record
from apps.core.exceptions import error_body
from apps.core.params import enum_param
from apps.core.pagination import DefaultPagination
from apps.rbac.permissions import IsActiveUser
from apps.rbac.services import scope_filter

from . import services
from .models import DataSubjectRequest, DsrStatus, DsrType
from .serializers import (
    ConsentGrantSerializer,
    ConsentSerializer,
    DsrCreateSerializer,
    DsrManageSerializer,
    DsrProcessSerializer,
    DsrSerializer,
)

PRIVACY_NOTICE = {
    "version": "2026-01",
    "controller": "SecureLearn LMS (synthetic coursework deployment)",
    "legal_basis": ["Contract / public task (teaching and assessment)", "Consent (optional purposes)"],
    "regulations": ["GDPR", "Egypt Personal Data Protection Law No. 151 of 2020"],
    "purposes": [p for p in ConsentPurpose.values],
    "data_collected": ["Account and contact data", "Enrolment, submissions, grades and attendance",
                       "Security logs (retained for audit)"],
    "retention": "Academic records are kept for 6 years after graduation and then anonymised. "
                 "Audit logs are append-only.",
    "rights": ["access", "rectification", "erasure (anonymisation)", "restriction", "withdraw consent"],
    "how_to_exercise": "Use 'My privacy' to withdraw consent or submit a data-subject request.",
}


class PrivacyNoticeView(APIView):
    """PUBLIC: the privacy notice needs no account."""

    permission_classes = [AllowAny]

    def get(self, request):
        return Response(PRIVACY_NOTICE)


class ConsentListView(APIView):
    """SELF: acts on request.user only."""

    permission_classes = [IsActiveUser]

    def get(self, request):
        rows = Consent.objects.filter(user=request.user).order_by("-granted_at", "id")
        return Response({"purposes": list(ConsentPurpose.values),
                         "results": ConsentSerializer(rows, many=True).data})

    def post(self, request):
        body = ConsentGrantSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        consent = services.grant_consent(request.user, body.validated_data["purpose"])
        record("consent.grant", request=request, object_type="consent", object_id=consent.pk)
        return Response(ConsentSerializer(consent).data, status=201)


class ConsentWithdrawView(APIView):
    permission_classes = [IsActiveUser]

    def post(self, request, purpose):
        if purpose not in ConsentPurpose.values:
            raise NotFound()
        consent = services.withdraw_consent(request.user, purpose)
        if consent is None:
            raise NotFound()
        record("consent.withdraw", request=request, object_type="consent", object_id=consent.pk)
        return Response(ConsentSerializer(consent).data)


class DsrListCreateView(APIView):
    """SELF: own data-subject requests."""

    permission_classes = [IsActiveUser]

    def get(self, request):
        rows = DataSubjectRequest.objects.filter(user=request.user).order_by("-created_at", "id")
        return Response({"results": DsrSerializer(rows, many=True).data})

    def post(self, request):
        body = DsrCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        dsr = services.open_request(request.user, **body.validated_data)  # user is never read from the body
        record("dsr.create", request=request, object_type="data_subject_request", object_id=dsr.pk)
        return Response(DsrSerializer(dsr).data, status=201)


class DsrManageListView(APIView):
    paginated = True
    allowed_query_params = ("status", "type",)
    required_permissions = {"GET": "dsr.view"}

    def get(self, request):
        qs = scope_filter(request.user, DataSubjectRequest.objects.select_related("user"), "dsr.view")
        status = enum_param(request, "status", DsrStatus.values)
        type_ = enum_param(request, "type", DsrType.values)
        if status:
            qs = qs.filter(status=status)
        if type_:
            qs = qs.filter(type=type_)
        paginator = DefaultPagination()
        page = paginator.paginate_queryset(qs.order_by("-created_at", "id"), request, view=self)
        return paginator.get_paginated_response(DsrManageSerializer(page, many=True).data)


class DsrProcessView(APIView):
    required_permissions = {"POST": "dsr.process"}

    def post(self, request, pk):
        body = DsrProcessSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        qs = scope_filter(request.user, DataSubjectRequest.objects.select_related("user"), "dsr.process")
        dsr = get_object_or_404(qs, pk=pk)
        dsr = services.process_request(dsr, handler=request.user, status=body.validated_data["status"],
                                       note=body.validated_data.get("note", ""), request=request)
        return Response(DsrManageSerializer(dsr).data)


class DataExportView(SelfAuthView):
    """SELF: JSON copy of the caller's own data (right of access / portability).

    POST, not GET: the current password is required (step-up) and must never travel in a query string.
    Failure paths RETURN their response (not raise) so the lockout counters are not rolled back.
    Staff without MFA are refused by IsActiveUser (no ``mfa_enrolment_allowed``). Throttled per
    user (scope "export"), not per IP, so users behind one NAT do not share a bucket."""

    # Keyed by user pk when authenticated (DRF ScopedRateThrottle). Empty when the project disables
    # throttling (tests), as for auth_throttle_classes().
    throttle_classes = [ClientIPScopedRateThrottle] if settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_CLASSES") else []
    throttle_scope = "export"

    def post(self, request):
        user = request.user
        body = ReauthSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        rid = getattr(request, "request_id", None)
        # Lock the caller's row and reload the lockout fields: parallel guesses are serialised and
        # each sees every earlier failure (same as accounts.views._reauth_failure).
        auth_service.lock_and_refresh_lockout(user)
        if auth_service.is_locked(user):
            return Response(error_body("locked", "Too many attempts. Try again later.", rid), status=429)
        if not user.check_password(body.validated_data["password"]):
            auth_service.register_failure(user, user.email)
            record("data.export", request=request, object_type="user", object_id=user.pk, outcome=Outcome.DENIED)
            return Response(error_body("validation_error", "Invalid input.", rid,
                                       {"password": ["Incorrect password."]}), status=400)
        data = services.build_export(user)
        record("data.export", request=request, object_type="user", object_id=user.pk)
        return Response(data)
