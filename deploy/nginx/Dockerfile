# syntax=docker/dockerfile:1
# Build the SPA, then serve it from unprivileged nginx (no Node in the runtime image).
FROM node:22-alpine AS spa
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.28-alpine
# Base image runs as uid 101; apk needs root briefly to pull in Alpine security fixes.
# This step REPLACES nginx.org's nginx package with Alpine's own signed nginx package.
# Why: the base image lags the CVE fix (it ships nginx 1.28.2; Alpine has 1.28.3+), and it pins
# nginx plus its dynamic modules (njs, xslt, geoip, image-filter) to one version, which blocks
# `apk upgrade`. We load no dynamic modules (see nginx.conf), so remove them and install
# Alpine's nginx. nginx.conf overrides pid/temp paths to /tmp, so Alpine's compiled-in paths are fine.
# Revert to the base image's nginx (drop this step) once nginx-unprivileged ships >= 1.28.3.
# curl: the compose healthcheck calls nginx -> mTLS -> gunicorn (D42).
# Cleanup: leftover .apk-new config, Alpine's http.d, and the orphaned nginx.org signing key.
USER root
RUN apk del --no-cache nginx-module-geoip nginx-module-image-filter nginx-module-njs nginx-module-xslt \
 && apk add --no-cache --upgrade nginx curl \
 && apk upgrade --no-cache \
 && rm -f /etc/nginx/*.apk-new /etc/apk/keys/nginx_signing.rsa.pub \
 && rm -rf /etc/nginx/http.d
COPY deploy/nginx/nginx.conf /etc/nginx/nginx.conf
COPY deploy/nginx/templates/ /etc/nginx/templates/
COPY deploy/nginx/security-headers.conf deploy/nginx/spa-csp.conf deploy/nginx/proxy-api.conf deploy/nginx/rate-limits.conf /etc/nginx/snippets/
COPY --from=spa /src/dist /usr/share/nginx/html
COPY deploy/nginx/security.txt /usr/share/nginx/html/.well-known/security.txt
EXPOSE 8080 8443
USER 101
