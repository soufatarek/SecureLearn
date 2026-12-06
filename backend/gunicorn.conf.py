"""Gunicorn settings (container runs with a read-only root filesystem)."""

import os

bind = "0.0.0.0:8000"
# GUNICORN_WORKERS: default 3; the 2026-12-05 load test (docs/evidence/loadtest/2026-12-05/RESULTS.md, run 3) passed the
# median threshold only with 8 workers, so deploy/compose/prod.yml sets 8 for the host that run was measured on.
workers = int(os.environ.get("GUNICORN_WORKERS", "3"))
threads = int(os.environ.get("GUNICORN_THREADS", "2"))
timeout = 30
graceful_timeout = 20
keepalive = 5
worker_tmp_dir = "/dev/shm"
max_requests = 2000
max_requests_jitter = 200
limit_request_line = 4094
limit_request_fields = 100
limit_request_field_size = 8190
control_socket_disable = True  # no gunicornc control socket: nothing to reach it, and the root fs is read-only
accesslog = None  # nginx writes the access log (JSON); Django logs app events
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOGLEVEL", "warning")
forwarded_allow_ips = os.environ.get("GUNICORN_FORWARDED_ALLOW_IPS", "127.0.0.1")  # compose sets the nginx address

import ssl  # noqa: E402

_tls_cert = os.environ.get("GUNICORN_TLS_CERT", "")
if _tls_cert:
    # Internal mTLS (D42): nginx must present a client certificate issued by the internal service CA.
    for _p in (_tls_cert, os.environ["GUNICORN_TLS_KEY"], os.environ["GUNICORN_TLS_CA"]):
        if not os.path.isfile(_p):
            raise RuntimeError(f"gunicorn TLS file missing: {_p}")
    certfile = _tls_cert
    keyfile = os.environ["GUNICORN_TLS_KEY"]
    ca_certs = os.environ["GUNICORN_TLS_CA"]
    cert_reqs = ssl.CERT_REQUIRED

    _ssl_ctx = None  # one context per worker process: the hook runs for every connection, and building a context
    #                  loads the CA and the key from disk each time

    def ssl_context(conf, default_ssl_context_factory):
        global _ssl_ctx
        if _ssl_ctx is None:
            ctx = default_ssl_context_factory()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            _ssl_ctx = ctx
        return _ssl_ctx
elif os.environ.get("GUNICORN_ALLOW_PLAINTEXT", "").lower() != "true":
    raise RuntimeError("GUNICORN_TLS_CERT is required (internal mTLS, D42); "
                       "GUNICORN_ALLOW_PLAINTEXT=true is for local debugging only")
