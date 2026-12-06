"""WP5 (D40): the generated OpenAPI document must cover every ``api/v1/`` URL pattern.

Skipped unless drf-spectacular is installed (dev dependency only). The schema is generated in memory; no schema
URL exists in any environment.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from django.urls import get_resolver
from django.urls.resolvers import URLPattern, URLResolver

pytest.importorskip("drf_spectacular")

BACKEND_DIR = Path(__file__).resolve().parents[3]

_NAMED_GROUP = re.compile(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)")
_ROUTE_PARAM = re.compile(r"<(?:\w+:)?(\w+)>")


def _normalise(route: str) -> str:
    route = _NAMED_GROUP.sub(r"{\1}", route)
    route = _ROUTE_PARAM.sub(r"{\1}", route)
    route = route.replace("^", "").replace("$", "")
    route = re.sub(r"\{\w+\}", "{}", route)  # spectacular names path parameters after the model field (pk -> id)
    return "/" + route.lstrip("/")


def _api_routes(patterns=None, prefix="") -> set[str]:
    out = set()
    for pattern in patterns if patterns is not None else get_resolver().url_patterns:
        piece = str(pattern.pattern)
        if isinstance(pattern, URLResolver):
            out |= _api_routes(pattern.url_patterns, prefix + piece)
        elif isinstance(pattern, URLPattern):
            full = prefix + piece
            if full.lstrip("^").startswith("api/v1/"):
                out.add(_normalise(full))
    return out


_GENERATE = (
    "import json, django; django.setup();"
    "from drf_spectacular.generators import SchemaGenerator;"
    "d = SchemaGenerator().get_schema(request=None, public=True);"
    "print(json.dumps({'paths': sorted(d['paths']), 'schemes': sorted(d['components']['securitySchemes'])}))"
)


def test_schema_covers_every_api_route():
    routes = _api_routes()
    assert len(routes) > 100  # sanity: the walk found the real URL configuration
    # A fresh interpreter under config.settings.schema: function-based views (apps.core.views) pick their schema
    # class at import time, so override_settings inside this already-configured process would not reach them.
    env = {**os.environ, "DJANGO_SETTINGS_MODULE": "config.settings.schema"}
    result = subprocess.run([sys.executable, "-c", _GENERATE], cwd=BACKEND_DIR, env=env,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    document = json.loads(result.stdout.strip().splitlines()[-1])
    missing = sorted(routes - {re.sub(r"\{\w+\}", "{}", path) for path in document["paths"]})
    assert not missing, f"URL patterns missing from the OpenAPI document: {missing}"
    assert set(document["schemes"]) >= {"bearerAuth", "csrfToken", "sessionCookie"}
