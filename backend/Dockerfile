# syntax=docker/dockerfile:1
# SecureLearn API image: slim, non-root, no compilers in the runtime stage.
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt requirements-dev.txt ./
ARG INSTALL_DEV=0
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && if [ "$INSTALL_DEV" = "1" ]; then /opt/venv/bin/pip install -r requirements-dev.txt; \
    else /opt/venv/bin/pip install -r requirements.txt; fi \
 && if [ "$INSTALL_DEV" != "1" ]; then /opt/venv/bin/pip uninstall -y pip; fi
# pip is a build-time tool only: its vendored pkg_resources (setuptools 70.3.0, CVE-2025-47273)
# is flagged by scanners and pip is not needed at runtime, so the prod venv ships without it.

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    DJANGO_SETTINGS_MODULE=config.settings.prod
# Apply Debian security updates (e.g. zlib1g) on top of the base image (fetched over HTTPS).
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY . .
# Code is owned by root and read-only for the app user.
# Coursework upload storage (WP2): a named volume mounted here inherits this ownership on first use.
RUN mkdir -p /var/lib/securelearn/uploads  && chown 10001:10001 /var/lib/securelearn/uploads  && chmod 700 /var/lib/securelearn/uploads
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/', timeout=3).status == 200 else 1)"]
CMD ["gunicorn", "config.wsgi:application", "-c", "gunicorn.conf.py"]
