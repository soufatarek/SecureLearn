"""Root URLconf. FROZEN: feature work does not edit this file.

Every app owns exactly one URL prefix under /api/v1/ and registers its routes in
``apps/<app>/urls.py`` (``urlpatterns`` list). There is no Django admin site.
"""

from django.urls import include, path

API_PREFIX = "api/v1/"

APP_URLS = [
    ("", "apps.core.urls"),  # health/, csrf/
    ("auth/", "apps.accounts.urls"),
    ("rbac/", "apps.rbac.urls"),
    ("admin/", "apps.administration.urls"),
    ("academics/", "apps.academics.urls"),
    ("delivery/", "apps.delivery.urls"),
    ("assessment/", "apps.assessment.urls"),
    ("records/", "apps.records.urls"),
    ("audit/", "apps.audit.urls"),
    ("privacy/", "apps.privacy.urls"),
]

urlpatterns = [path(API_PREFIX + prefix, include(module)) for prefix, module in APP_URLS]

handler400 = "apps.core.views.bad_request"
handler403 = "apps.core.views.permission_denied"
handler404 = "apps.core.views.not_found"
handler500 = "apps.core.views.server_error"
