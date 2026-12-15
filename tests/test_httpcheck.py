import json
import unittest
from unittest import mock

from netcheck import httpcheck
from netcheck.models import HttpEndpointResult, ProviderAttempt
from netcheck.web import FetchResult


def _ok_fetch(body="", status=200):
    return FetchResult(ok=True, status=status, body=body, elapsed=0.05)


class ParserTests(unittest.TestCase):
    def test_parse_trace(self):
        fields = httpcheck.parse_trace("fl=1\nip=203.0.113.5\nloc=RU\n")
        self.assertEqual(fields["ip"], "203.0.113.5")
        self.assertEqual(fields["country"], "RU")

    def test_parse_trace_empty_or_bad_location(self):
        self.assertEqual(httpcheck.parse_trace("")["ip"], None)
        fields = httpcheck.parse_trace("ip=203.0.113.5\nloc=rus\n")
        self.assertEqual(fields["ip"], "203.0.113.5")
        self.assertIsNone(fields["country"])

    def test_ipinfo(self):
        fields = httpcheck.GEO_PARSERS["ipinfo.io"](
            {
                "ip": "203.0.113.5",
                "org": "AS12345 Example LLC",
                "country": "RU",
                "region": "Moscow",
                "city": "Moscow",
                "timezone": "Europe/Moscow",
                "postal": "101000",
                "loc": "55.75,37.61",
            }
        )
        self.assertEqual(fields["ip"], "203.0.113.5")
        self.assertEqual(fields["asn"], "AS12345")
        self.assertEqual(fields["organization"], "Example LLC")
        self.assertEqual(fields["coordinates"], "55.75,37.61")
        self.assertEqual(fields["country"], "RU")

    def test_ipwho(self):
        fields = httpcheck.GEO_PARSERS["ipwho.is"](
            {
                "ip": "203.0.113.5",
                "success": True,
                "country": "Russia",
                "country_code": "RU",
                "continent": "Europe",
                "region": "Moscow",
                "city": "Moscow",
                "postal": "101000",
                "latitude": 55.75,
                "longitude": 37.61,
                "timezone": {"id": "Europe/Moscow"},
                "connection": {"asn": 12345, "org": "Example", "isp": "ExampleISP"},
            }
        )
        self.assertEqual(fields["asn"], "AS12345")
        self.assertEqual(fields["organization"], "Example")
        self.assertEqual(fields["isp"], "ExampleISP")
        self.assertEqual(fields["country_name"], "Russia")
        self.assertEqual(fields["continent"], "Europe")
        self.assertEqual(fields["coordinates"], "55.7500,37.6100")
        self.assertEqual(fields["timezone"], "Europe/Moscow")

    def test_ipapi_co(self):
        fields = httpcheck.GEO_PARSERS["ipapi.co"](
            {
                "ip": "203.0.113.5",
                "asn": "AS12345",
                "org": "Example",
                "country": "Russia",
                "country_code": "RU",
                "continent_code": "EU",
                "region": "Moscow",
                "city": "Moscow",
                "postal": "101000",
                "timezone": "Europe/Moscow",
                "latitude": 55.75,
                "longitude": 37.61,
            }
        )
        self.assertEqual(fields["asn"], "AS12345")
        self.assertEqual(fields["continent"], "Europe")
        self.assertEqual(fields["coordinates"], "55.7500,37.6100")

    def test_ip_sb(self):
        fields = httpcheck.GEO_PARSERS["api.ip.sb"](
            {
                "ip": "203.0.113.5",
                "asn": 12345,
                "organization": "Example",
                "isp": "ExampleISP",
                "country": "Russia",
                "country_code": "RU",
                "continent_code": "EU",
                "region": "Moscow",
                "city": "Moscow",
                "postal_code": "101000",
                "timezone": "Europe/Moscow",
                "latitude": 55.75,
                "longitude": 37.61,
            }
        )
        self.assertEqual(fields["asn"], "AS12345")
        self.assertEqual(fields["postal"], "101000")
        self.assertEqual(fields["isp"], "ExampleISP")

    def test_ipapi_is(self):
        fields = httpcheck.GEO_PARSERS["ipapi.is"](
            {
                "ip": "203.0.113.5",
                "asn": "AS12345 Example",
                "company": "Example Company",
                "isp": "ExampleISP",
                "country": "Russia",
                "country_code": "RU",
                "region": "Moscow",
                "city": "Moscow",
                "timezone": "Europe/Moscow",
                "lat": 55.75,
                "lon": 37.61,
            }
        )
        self.assertEqual(fields["asn"], "AS12345")
        self.assertEqual(fields["organization"], "Example Company")
        self.assertEqual(fields["isp"], "ExampleISP")

    def test_ipify(self):
        fields = httpcheck.GEO_PARSERS["api.ipify.org"]({"ip": "203.0.113.5"})
        self.assertEqual(fields["ip"], "203.0.113.5")
        self.assertIsNone(fields["city"])


class EndpointTests(unittest.TestCase):
    def test_endpoint_urls(self):
        self.assertEqual(
            httpcheck.ENDPOINT_URLS["cloudflare-ip"][6],
            "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        )
        self.assertEqual(len(httpcheck.CONNECTIVITY_ENDPOINTS), 4)

    def test_cloudflare_ip_ok(self):
        with mock.patch.object(
            httpcheck, "fetch", return_value=_ok_fetch("fl=1\nip=203.0.113.5\n", 200)
        ):
            result = httpcheck.check_endpoint("cloudflare-ip", 4, 5.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.status, 200)

    def test_cloudflare_ip_bad_status(self):
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("fl=1\nip=1\n", 403)):
            result = httpcheck.check_endpoint("cloudflare-ip", 4, 5.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "http_status")

    def test_cloudflare_ip_missing_fields(self):
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("ok", 200)):
            result = httpcheck.check_endpoint("cloudflare-ip", 4, 5.0)
        self.assertEqual(result.error_kind, "invalid_response")

    def test_cloudflare_requires_204(self):
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("", 204)):
            self.assertTrue(httpcheck.check_endpoint("cloudflare", 4, 5.0).ok)
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("", 200)):
            result = httpcheck.check_endpoint("cloudflare", 4, 5.0)
        self.assertEqual(result.error_kind, "http_status")

    def test_apple_requires_success_body(self):
        with mock.patch.object(
            httpcheck, "fetch", return_value=_ok_fetch("<html>Success</html>", 200)
        ):
            self.assertTrue(httpcheck.check_endpoint("apple", 4, 5.0).ok)
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("captive", 200)):
            result = httpcheck.check_endpoint("apple", 4, 5.0)
        self.assertEqual(result.error_kind, "invalid_response")

    def test_fetch_error_is_propagated(self):
        failure = FetchResult(
            ok=False,
            elapsed=0.1,
            error_kind="timeout_connect",
            error_detail="timed out",
            dns_seconds=0.01,
        )
        with mock.patch.object(httpcheck, "fetch", return_value=failure):
            result = httpcheck.check_endpoint("google", 4, 5.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "timeout_connect")
        self.assertEqual(result.error_detail, "timed out")

    def test_use_proxy_is_forwarded(self):
        with mock.patch.object(
            httpcheck, "fetch", return_value=_ok_fetch("", 204)
        ) as fetch:
            httpcheck.check_endpoint("cloudflare", 4, 5.0, use_proxy=False)
        self.assertFalse(fetch.call_args.kwargs["use_proxy"])


class GeoProviderTests(unittest.TestCase):
    def test_success(self):
        payload = json.dumps({"ip": "203.0.113.5", "country": "RU"}).encode()
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch(payload.decode(), 200)):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertEqual(fields["ip"], "203.0.113.5")
        self.assertTrue(attempt.ok)
        self.assertEqual(attempt.provider, "ipinfo.io")

    def test_network_failure(self):
        failure = FetchResult(ok=False, elapsed=0.1, error_kind="timeout_connect")
        with mock.patch.object(httpcheck, "fetch", return_value=failure):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertIsNone(fields)
        self.assertFalse(attempt.ok)
        self.assertEqual(attempt.error_kind, "timeout_connect")

    def test_http_error_status(self):
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("bad", 500)):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertIsNone(fields)
        self.assertEqual(attempt.error_kind, "http_status")

    def test_invalid_json(self):
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch("not json", 200)):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertIsNone(fields)
        self.assertEqual(attempt.error_kind, "invalid_response")

    def test_ipwho_success_false(self):
        payload = json.dumps({"success": False, "ip": "203.0.113.5"})
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch(payload, 200)):
            fields, attempt = httpcheck.fetch_geo_provider("ipwho.is", 4, 5.0)
        self.assertIsNone(fields)
        self.assertEqual(attempt.error_kind, "invalid_response")

    def test_missing_ip(self):
        payload = json.dumps({"city": "Moscow"})
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch(payload, 200)):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertIsNone(fields)
        self.assertEqual(attempt.error_kind, "invalid_response")

    def test_family_mismatch(self):
        payload = json.dumps({"ip": "2001:db8::1"})
        with mock.patch.object(httpcheck, "fetch", return_value=_ok_fetch(payload, 200)):
            fields, attempt = httpcheck.fetch_geo_provider("ipinfo.io", 4, 5.0)
        self.assertIsNone(fields)
        self.assertEqual(attempt.error_kind, "invalid_response")

    def test_ipify_url_and_proxy(self):
        payload = json.dumps({"ip": "2001:db8::5"})
        with mock.patch.object(
            httpcheck, "fetch", return_value=_ok_fetch(payload, 200)
        ) as fetch:
            fields, attempt = httpcheck.fetch_geo_provider("api.ipify.org", 6, 5.0, use_proxy=False)
        self.assertEqual(fields["ip"], "2001:db8::5")
        self.assertTrue(attempt.ok)
        self.assertIn("api6.ipify.org", fetch.call_args.args[0])
        self.assertFalse(fetch.call_args.kwargs["use_proxy"])


def _attempt(provider, ok=True, via_proxy=False):
    return ProviderAttempt(
        provider=provider,
        ok=ok,
        elapsed=0.01,
        error_kind=None if ok else "timeout",
        via_proxy=via_proxy,
    )


class AssembleGeoTests(unittest.TestCase):
    def _results(self, **providers):
        results = {}
        for provider in httpcheck.GEO_PROVIDERS:
            results[provider] = providers.get(provider, (None, _attempt(provider, False)))
        return results

    def test_priority_ipinfo_first(self):
        results = self._results(
            **{
                "ipinfo.io": ({"ip": "203.0.113.5", "country": "RU"}, _attempt("ipinfo.io")),
                "ipwho.is": ({"ip": "203.0.113.5", "country": "US"}, _attempt("ipwho.is")),
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.source, "ipinfo.io")
        self.assertEqual(details.country, "RU")

    def test_next_provider_when_primary_missing(self):
        results = self._results(
            **{"ipwho.is": ({"ip": "203.0.113.5", "city": "Moscow"}, _attempt("ipwho.is"))}
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.source, "ipwho.is")
        self.assertEqual(details.city, "Moscow")

    def test_non_geo_fields_merged(self):
        results = self._results(
            **{
                "ipinfo.io": (
                    {"ip": "203.0.113.5", "country": "RU", "city": "Moscow"},
                    _attempt("ipinfo.io"),
                ),
                "ipwho.is": (
                    {
                        "ip": "203.0.113.5",
                        "asn": "AS12345",
                        "organization": "Example",
                        "isp": "ExampleISP",
                        "city": "Other",
                    },
                    _attempt("ipwho.is"),
                ),
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.asn, "AS12345")
        self.assertEqual(details.organization, "Example")
        self.assertEqual(details.isp, "ExampleISP")
        self.assertEqual(details.city, "Moscow")

    def test_city_group_is_not_mixed_between_providers(self):
        results = self._results(
            **{
                "ipinfo.io": (
                    {"ip": "203.0.113.5", "city": "Moscow", "coordinates": None, "postal": None},
                    _attempt("ipinfo.io"),
                ),
                "ipwho.is": (
                    {
                        "ip": "203.0.113.5",
                        "city": "Moscow",
                        "coordinates": "55.7500,37.6100",
                        "postal": "101000",
                    },
                    _attempt("ipwho.is"),
                ),
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.city, "Moscow")
        self.assertIsNone(details.coordinates)
        self.assertIsNone(details.postal)

    def test_city_group_taken_from_fallback_when_primary_has_none(self):
        results = self._results(
            **{
                "ipinfo.io": (
                    {"ip": "203.0.113.5", "country": "RU"},
                    _attempt("ipinfo.io"),
                ),
                "ipwho.is": (
                    {
                        "ip": "203.0.113.5",
                        "city": "Moscow",
                        "coordinates": "55.7500,37.6100",
                        "postal": "101000",
                    },
                    _attempt("ipwho.is"),
                ),
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.source, "ipinfo.io")
        self.assertEqual(details.city, "Moscow")
        self.assertEqual(details.coordinates, "55.7500,37.6100")
        self.assertEqual(details.postal, "101000")

    def test_coordinates_only_group_taken_from_one_provider(self):
        results = self._results(
            **{
                "ipinfo.io": (
                    {"ip": "203.0.113.5", "city": None, "coordinates": None, "postal": None},
                    _attempt("ipinfo.io"),
                ),
                "ipwho.is": (
                    {"ip": "203.0.113.5", "coordinates": "55.7500,37.6100", "postal": "101000"},
                    _attempt("ipwho.is"),
                ),
                "ipapi.co": (
                    {"ip": "203.0.113.5", "city": "Other", "postal": "999999"},
                    _attempt("ipapi.co"),
                ),
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertEqual(details.city, None)
        self.assertEqual(details.coordinates, "55.7500,37.6100")
        self.assertEqual(details.postal, "101000")

    def test_falls_back_to_ipify_before_trace(self):
        results = self._results()
        details = httpcheck.assemble_geo(
            4,
            results,
            ({"ip": "203.0.113.6"}, _attempt("api.ipify.org")),
            ({"ip": "203.0.113.5", "country": "RU"}, _attempt("cloudflare-trace")),
        )
        self.assertEqual(details.source, "api.ipify.org")
        self.assertEqual(details.ip, "203.0.113.6")
        self.assertIsNone(details.country)

    def test_falls_back_to_trace_when_ipify_fails(self):
        results = self._results()
        details = httpcheck.assemble_geo(
            4,
            results,
            (None, _attempt("api.ipify.org", False)),
            ({"ip": "203.0.113.5", "country": "RU"}, _attempt("cloudflare-trace")),
        )
        self.assertEqual(details.source, "cloudflare-trace")
        self.assertEqual(details.ip, "203.0.113.5")
        self.assertEqual(details.country, "RU")

    def test_ipify_only(self):
        results = self._results()
        details = httpcheck.assemble_geo(
            4,
            results,
            ({"ip": "203.0.113.6"}, _attempt("api.ipify.org")),
            (None, _attempt("cloudflare-trace", False)),
        )
        self.assertEqual(details.source, "api.ipify.org")
        self.assertEqual(details.ip, "203.0.113.6")

    def test_nothing_available(self):
        details = httpcheck.assemble_geo(
            4,
            self._results(),
            (None, _attempt("api.ipify.org", False)),
            (None, _attempt("cloudflare-trace", False)),
        )
        self.assertIsNone(details)

    def test_via_proxy_from_primary_provider(self):
        results = self._results(
            **{
                "ipinfo.io": (
                    {"ip": "203.0.113.5"},
                    _attempt("ipinfo.io", via_proxy=True),
                )
            }
        )
        details = httpcheck.assemble_geo(
            4, results, (None, _attempt("api.ipify.org", False)), (None, _attempt("cloudflare-trace", False))
        )
        self.assertTrue(details.via_proxy)
        self.assertEqual(len(details.attempts), 7)

    def test_trace_attempt(self):
        endpoint = HttpEndpointResult(
            name="cloudflare-ip",
            url="u",
            ok=True,
            status=200,
            body="ip=203.0.113.5\nloc=RU\n",
        )
        fields, attempt = httpcheck.trace_attempt(endpoint)
        self.assertTrue(attempt.ok)
        self.assertEqual(fields["ip"], "203.0.113.5")

        failed = HttpEndpointResult(name="cloudflare-ip", url="u", ok=False, error_kind="timeout")
        fields, attempt = httpcheck.trace_attempt(failed)
        self.assertIsNone(fields)
        self.assertFalse(attempt.ok)
        self.assertEqual(attempt.error_kind, "timeout")

        fields, attempt = httpcheck.trace_attempt(None)
        self.assertIsNone(fields)
        self.assertFalse(attempt.ok)

        no_body = HttpEndpointResult(name="cloudflare-ip", url="u", ok=True, status=200, body="")
        fields, attempt = httpcheck.trace_attempt(no_body)
        self.assertEqual(attempt.error_kind, "invalid_response")


def _endpoint(name, ok=True, error_kind=None, connect_seconds=0.01, via_proxy=False):
    return HttpEndpointResult(
        name=name,
        url="https://example/" + name,
        ok=ok,
        status=200 if ok else None,
        error_kind=None if ok else error_kind,
        connect_seconds=connect_seconds,
        via_proxy=via_proxy,
    )


class BuildHttpFamilyTests(unittest.TestCase):
    def _endpoints(self, states):
        names = ("cloudflare-ip", "cloudflare", "google", "apple")
        return [_endpoint(name, ok=state, error_kind=None if state else "timeout_connect") for name, state in zip(names, states)]

    def test_all_ok(self):
        result = httpcheck.build_http_family(4, self._endpoints([True, True, True, True]))
        self.assertTrue(result.ok)
        self.assertEqual(result.state, "ok")
        self.assertEqual((result.ok_count, result.total), (4, 4))

    def test_partial(self):
        result = httpcheck.build_http_family(4, self._endpoints([True, True, False, False]))
        self.assertTrue(result.ok)
        self.assertEqual(result.state, "partial")

    def test_dns_problem(self):
        names = ("cloudflare-ip", "cloudflare", "google", "apple")
        endpoints = [_endpoint("cloudflare-ip", ok=True)] + [
            _endpoint(name, ok=False, error_kind="dns_failed") for name in names[1:]
        ]
        result = httpcheck.build_http_family(4, endpoints)
        self.assertEqual(result.state, "dns_problem")

    def test_tls_intercepted(self):
        endpoints = [
            _endpoint("cloudflare-ip", ok=False, error_kind="tls_error"),
            _endpoint("cloudflare", ok=False, error_kind="tls_cert"),
            _endpoint("google", ok=False, error_kind="timeout_tls"),
            _endpoint("apple", ok=False, error_kind="tls_error"),
        ]
        result = httpcheck.build_http_family(4, endpoints)
        self.assertFalse(result.ok)
        self.assertEqual(result.state, "tls_intercepted")

    def test_tls_without_connect_phase_is_not_intercepted(self):
        endpoints = [
            _endpoint("cloudflare", ok=False, error_kind="tls_error", connect_seconds=None)
        ]
        result = httpcheck.build_http_family(4, endpoints)
        self.assertEqual(result.state, "none")

    def test_mixed_failures_are_none(self):
        endpoints = [
            _endpoint("cloudflare", ok=False, error_kind="tls_error"),
            _endpoint("google", ok=False, error_kind="timeout_connect"),
        ]
        result = httpcheck.build_http_family(4, endpoints)
        self.assertEqual(result.state, "none")

    def test_via_proxy_aggregated(self):
        endpoints = [
            _endpoint("cloudflare", ok=True, via_proxy=True),
            _endpoint("google", ok=True, via_proxy=False),
        ]
        result = httpcheck.build_http_family(4, endpoints)
        self.assertTrue(result.via_proxy)


if __name__ == "__main__":
    unittest.main()
