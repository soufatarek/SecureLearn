"""Offline OpenAPI generation only (D40): test settings + drf-spectacular. No schema URL is served anywhere.

    DJANGO_SETTINGS_MODULE=config.settings.schema python manage.py spectacular --file ../docs/api/openapi.yaml --validate
"""

from .test import *  # noqa: F401,F403
from .test import REST_FRAMEWORK

INSTALLED_APPS += ["drf_spectacular"]  # noqa: F405
REST_FRAMEWORK = {**REST_FRAMEWORK, "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema"}

def add_plain_django_views(result, generator, request, public):
    """Post-processing hook: ``health/`` is a plain Django view (not DRF), which drf-spectacular cannot see, and
    runtime code gets no schema decorators (D40), so it is documented here."""
    result["paths"]["/api/v1/health/"] = {"get": {
        "operationId": "health_retrieve", "tags": ["health"], "summary": "Liveness probe",
        "description": "Unauthenticated; returns a constant body and no internal state.", "security": [],
        "responses": {"200": {"description": "Service is up",
                              "content": {"application/json": {"schema": {
                                  "type": "object", "properties": {"status": {"type": "string", "example": "ok"}}}}}}}}}
    return result


SPECTACULAR_SETTINGS = {
    "POSTPROCESSING_HOOKS": ["drf_spectacular.hooks.postprocess_schema_enums",
                             "config.settings.schema.add_plain_django_views"],
    "TITLE": "SecureLearn LMS API",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
    "APPEND_COMPONENTS": {"securitySchemes": {
        "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        "csrfToken": {"type": "apiKey", "in": "header", "name": "X-CSRFToken"},
        "sessionCookie": {"type": "apiKey", "in": "cookie", "name": "__Host-sl_session"}}},
    "SECURITY": [{"bearerAuth": [], "sessionCookie": []}],
}
