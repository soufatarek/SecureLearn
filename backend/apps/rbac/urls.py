"""URL registration point for apps.rbac (mounted by config/urls.py; see docs/SPEC.md)."""

from django.urls import path

from . import views

app_name = "rbac"

urlpatterns = [
    path("roles/", views.RoleListView.as_view(), name="roles"),
    path("grants/", views.GrantListCreateView.as_view(), name="grants"),
    path("grants/<uuid:pk>/revoke/", views.GrantRevokeView.as_view(), name="grant-revoke"),
    path("access-review/", views.AccessReviewListView.as_view(), name="access-review"),
    path("access-review/<uuid:pk>/confirm/", views.AccessReviewConfirmView.as_view(), name="review-confirm"),
    path("access-review/<uuid:pk>/revoke/", views.AccessReviewRevokeView.as_view(), name="review-revoke"),
]
