"""URL registration point for apps.privacy (mounted by config/urls.py; see docs/SPEC.md)."""

from django.urls import path, re_path

from apps.accounts.models import ConsentPurpose

from . import views

app_name = "privacy"

urlpatterns = [
    path("notice/", views.PrivacyNoticeView.as_view(), name="notice"),
    path("consents/", views.ConsentListView.as_view(), name="consents"),
    re_path(r"^consents/(?P<purpose>" + "|".join(ConsentPurpose.values) + r")/withdraw/$",
            views.ConsentWithdrawView.as_view(), name="consent-withdraw"),
    path("dsr/", views.DsrListCreateView.as_view(), name="dsr"),
    path("dsr/manage/", views.DsrManageListView.as_view(), name="dsr-manage"),
    path("dsr/<uuid:pk>/process/", views.DsrProcessView.as_view(), name="dsr-process"),
    path("export/", views.DataExportView.as_view(), name="export"),
]
