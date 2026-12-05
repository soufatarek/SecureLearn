"""URL registration point for apps.audit (mounted by config/urls.py; see docs/SPEC.md).
Read-only viewer: the only POST is chain verification, which changes nothing."""

from django.urls import path

from . import views

app_name = "audit"

urlpatterns = [
    path("logs/", views.AuditLogListView.as_view(), name="logs"),
    path("security-events/", views.SecurityEventListView.as_view(), name="security-events"),
    path("dashboard/", views.SecurityDashboardView.as_view(), name="dashboard"),
    path("verify/", views.VerifyChainView.as_view(), name="verify"),
]
