# MinIO warm tier (D44, WP7c). Upstream stopped publishing community images in 2025 (quay.io/minio/minio is frozen before the
# CVE-2025-62506 fix), so this uses Chainguard's free rebuild, pinned by digest.
# Digest resolved 2026-12-05 with: docker buildx imagetools inspect cgr.dev/chainguard/minio:latest-dev
# Re-pin monthly (residual risk 17). The -dev variant is needed for /bin/sh and apk.
FROM cgr.dev/chainguard/minio:latest-dev@sha256:3ba9d4f45ca08987e5820ce22646090cb238235ad1230d7a0671427472b5a60d
USER root
RUN apk add --no-cache curl && mkdir -p /data /certs/CAs && chown 65532:65532 /data
USER 65532
