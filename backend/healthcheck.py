"""Container healthcheck: GET /api/v1/health/ on loopback, over mTLS when gunicorn is configured for it (D42)."""

import http.client
import os
import ssl
import sys


def main() -> int:
    try:
        if os.environ.get("GUNICORN_TLS_CERT"):
            ctx = ssl.create_default_context(cafile=os.environ["GUNICORN_TLS_CA"])
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            # The backend leaf carries clientAuth and IP:127.0.0.1, so the hostname check passes on loopback.
            ctx.load_cert_chain(os.environ["GUNICORN_TLS_CERT"], os.environ["GUNICORN_TLS_KEY"])
            conn = http.client.HTTPSConnection("127.0.0.1", 8000, timeout=3, context=ctx)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=3)
        try:
            conn.request("GET", "/api/v1/health/")
            return 0 if conn.getresponse().status == 200 else 1
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - any failure means unhealthy
        return 1


if __name__ == "__main__":
    sys.exit(main())
