"""URL registration point for apps.records (mounted by config/urls.py; see docs/SPEC.md)."""

from django.urls import path

from . import views

app_name = "records"

urlpatterns = [
    path("my/transcript/", views.MyTranscriptView.as_view(), name="my-transcript"),
    path("my/progress/", views.MyProgressView.as_view(), name="my-progress"),
    path("transcripts/<uuid:user_id>/", views.TranscriptView.as_view(), name="transcript"),
    path("my/certificates/", views.MyCertificatesView.as_view(), name="my-certificates"),
    path("certificates/<uuid:user_id>/", views.CertificatesView.as_view(), name="certificates"),
    path("reports/progress/", views.ProgressReportView.as_view(), name="report-progress"),
    path("reports/export/", views.ReportExportView.as_view(), name="report-export"),
]
