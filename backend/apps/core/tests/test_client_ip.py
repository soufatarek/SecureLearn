"""get_client_ip trusts CLIENT_IP_HEADER only from configured proxy networks."""

import ipaddress

from django.test import RequestFactory, SimpleTestCase, override_settings

from apps.core.middleware import get_client_ip

TRUSTED = [ipaddress.ip_network("172.31.251.4/32")]


@override_settings(CLIENT_IP_HEADER="HTTP_X_REAL_IP", TRUSTED_PROXY_IPS=TRUSTED)
class ClientIPTests(SimpleTestCase):
    def _req(self, remote, header=None):
        extra = {"REMOTE_ADDR": remote}
        if header is not None:
            extra["HTTP_X_REAL_IP"] = header
        return RequestFactory().get("/", **extra)

    def test_header_honoured_from_trusted_peer(self):
        self.assertEqual(get_client_ip(self._req("172.31.251.4", "203.0.113.9")), "203.0.113.9")

    def test_header_ignored_from_untrusted_peer(self):
        self.assertEqual(get_client_ip(self._req("198.51.100.7", "203.0.113.9")), "198.51.100.7")

    def test_invalid_header_falls_back_to_remote_addr(self):
        self.assertEqual(get_client_ip(self._req("172.31.251.4", "not-an-ip")), "172.31.251.4")

    @override_settings(TRUSTED_PROXY_IPS=[])
    def test_empty_trust_list_never_trusts_header(self):
        self.assertEqual(get_client_ip(self._req("172.31.251.4", "203.0.113.9")), "172.31.251.4")


class ThrottleIdentTests(SimpleTestCase):
    """DRF throttles key on request.client_ip, not a spoofable X-Forwarded-For."""

    def _drf_request(self):
        from rest_framework.request import Request

        http = RequestFactory().get("/", REMOTE_ADDR="198.51.100.7", HTTP_X_FORWARDED_FOR="1.2.3.4, 5.6.7.8")
        http.client_ip = get_client_ip(http)  # what RequestIDMiddleware does
        return Request(http)

    @override_settings(CLIENT_IP_HEADER="HTTP_X_REAL_IP", TRUSTED_PROXY_IPS=TRUSTED)
    def test_ident_ignores_spoofed_xff_from_untrusted_peer(self):
        from apps.accounts.throttles import (
            AuthRateThrottle,
            ClientIPAnonRateThrottle,
            ClientIPScopedRateThrottle,
            ClientIPUserRateThrottle,
        )

        request = self._drf_request()
        self.assertEqual(request.client_ip, "198.51.100.7")
        for cls in (ClientIPAnonRateThrottle, ClientIPUserRateThrottle, ClientIPScopedRateThrottle, AuthRateThrottle):
            self.assertEqual(cls.get_ident(cls.__new__(cls), request), "198.51.100.7", cls.__name__)
