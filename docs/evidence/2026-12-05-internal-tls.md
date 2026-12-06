# Internal TLS check, live stack (2026-12-05)

Command: `sh deploy/scripts/check-internal-tls.sh securelearn` run against the live project after cutover (about 20:55 UTC). Throwaway `--rm` containers on the internal networks were used; no live container was restarted.

```
PASS  T1 backend refuses plain HTTP (ERR RemoteDisconnected: Remote end closed connection without response)
PASS  T2 no client certificate is refused (ERR SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate required (_ssl.c:2581))
PASS  T3 TLS 1.2-only client is refused (ERR SSLError: [SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:1011))
PASS  T4 redis.crt as client certificate is refused (ERR SSLError: [SSL: SSLV3_ALERT_UNSUPPORTED_CERTIFICATE] ssl/tls alert unsupported certificate (_ssl.c:2581))
PASS  T5 nginx-client.crt gets 200 over mTLS
PASS  T6 nginx health status is healthy
PASS  T7 Redis gives no PONG without TLS (Error: Connection reset by peer)
PASS  T8 Redis refuses a TLS 1.2-only client (ERR SSLError: [SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:1011))
PASS  T9 settings.CACHES client connecting by IP fails certificate verification (ERR ConnectionError: Error 1 connecting to 172.18.0.3:6379. [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: IP address mismatch, )
PASS  T10 Postgres session: ssl=t, TLSv1.3
      gunicorn: VERSION TLSv1.3 | redis: VERSION TLSv1.3 | postgres: TLSv1.3
PASS  T11 gunicorn, Redis and Postgres all negotiated TLSv1.3
PASS  T12 Redis runs as uid 999
PASS  T13 Django cache set/get over Redis TLS
PASS  T14 celery inspect ping answered by the worker over the TLS broker
PASS  T15a upstream CSP with sandbox is kept, once
PASS  T15b a response without a CSP gets the fixed API policy

check-internal-tls.sh: all checks PASS (project securelearn)
```
