"""URL registration point for apps.administration (mounted by config/urls.py; see docs/SPEC.md)."""

from django.urls import path
from rest_framework.routers import SimpleRouter

from . import views

app_name = "administration"

router = SimpleRouter()
router.register("users", views.UserAdminViewSet, basename="user")

urlpatterns = [
    path("system/", views.SystemSettingsView.as_view(), name="system"),
    *router.urls,
]
