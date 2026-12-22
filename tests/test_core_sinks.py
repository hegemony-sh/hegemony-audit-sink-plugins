# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests for the core sinks: registration, syslog, HTTPS, OTLP and the presets."""

from __future__ import annotations

import asyncio
import gzip
import json
import ssl
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from importlib.metadata import entry_points
from typing import Any

import httpx
import pytest

import hegemony_audit_sink_core as core
import hegemony_audit_sink_sdk as sdk
from hegemony_audit_sink_core import _common, https, otlp, presets, syslog

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def _event(seq: int, body: bytes | None = None, **overrides: Any) -> sdk.AuditEvent:
    fields: dict[str, Any] = {
        "id": f"00000000-0000-0000-0000-{seq:012d}",
        "seq": seq,
        "time": NOW,
        "event_type": "entity.updated",
        "severity": sdk.Severity.WARNING,
        "body": body if body is not None else json.dumps({"seq": seq}).encode(),
    }
    fields.update(overrides)
    return sdk.AuditEvent(**fields)


def _batch(*seqs: int, fmt: str = sdk.EventFormat.HEGEMONY_JSON) -> sdk.AuditEventBatch:
    return sdk.AuditEventBatch(
        events=tuple(_event(seq) for seq in seqs), format=fmt, content_type="application/json"
    )


class FakeServices:
    def __init__(
        self,
        secrets: dict[str, str] | None = None,
        refuse: bool = False,
        addresses: list[str] | None = None,
    ) -> None:
        self.secrets = secrets or {}
        self.refuse = refuse
        self.addresses = addresses
        self.checked: list[tuple[str, int]] = []

    async def resolve_secret_ref(self, ref, *, source):
        return None if ref is None else self.secrets[ref]

    def validate_secret_ref(self, ref, *, field_name, required=False):
        if ref in (None, ""):
            if required:
                raise ValueError(f"'{field_name}' is required")
            return None
        if not str(ref).startswith("{{"):
            raise ValueError(f"'{field_name}' must be a secret reference")
        return ref

    async def ssl_context(self, *, client_cert_ref=None, client_key_ref=None):
        return ssl.create_default_context()

    def check_destination(self, host, port):
        raise AssertionError("core sinks use resolve_destination, which returns the addresses")

    async def resolve_destination(self, host, port):
        self.checked.append((host, port))
        if self.refuse:
            raise PermissionError(f"{host} resolves to 127.0.0.1, a local or metadata address")
        if self.addresses is not None:
            return self.addresses
        return [host] if host[0].isdigit() else ["192.0.2.10"]


def _ctx(config: dict[str, Any], services: FakeServices | None = None) -> sdk.AuditSinkContext:
    return sdk.AuditSinkContext(
        sink_id="sink-1", instance_id="prod-eu", config=config, services=services or FakeServices()
    )


class _Registry:
    api_version = sdk.SDK_ABI_VERSION

    def __init__(self) -> None:
        self.types: dict[str, dict[str, Any]] = {}

    def register_sink_type(self, **kwargs):
        self.types[kwargs["sink_type"]] = kwargs

    def register_preset(self, **kwargs):
        self.types[kwargs["sink_type"]] = kwargs


def test_register_refuses_an_older_platform_abi():
    registry = _Registry()
    registry.api_version = core.REQUIRED_ABI - 1

    with pytest.raises(RuntimeError, match="needs audit sink SDK ABI 2 or later"):
        core.register(registry)
    assert registry.types == {}


def test_entry_point_is_declared():
    names = {entry.name: entry.value for entry in entry_points(group="hegemony.audit_sinks")}
    assert names.get("core_sinks") == "hegemony_audit_sink_core:register"


def test_register_adds_the_transports_and_presets():
    registry = _Registry()
    core.register(registry)

    assert set(registry.types) == {"syslog", "https", "otlp", "splunk_hec", "elastic"}
    assert sdk.EventFormat.CEF in registry.types["syslog"]["formats"]
    assert registry.types["splunk_hec"]["base_sink_type"] == "https"
    for info in registry.types.values():
        schema = info["config_schema"]
        assert set(schema["required"]) <= set(schema["properties"])
        for name in ("token", "api_key", "client_cert_ref", "client_key_ref"):
            if name in schema["properties"]:
                assert schema["properties"][name]["x_secret_ref"] is True


# ---------------------------------------------------------------------------
# Common helpers
# ---------------------------------------------------------------------------


def test_retry_after_reads_seconds_and_http_dates():
    assert _common.retry_after_seconds("30") == 30.0
    assert _common.retry_after_seconds("-5") == 0.0
    assert _common.retry_after_seconds("99999") == 3600.0
    assert _common.retry_after_seconds(None) is None
    assert _common.retry_after_seconds("soon") is None
    when = "Mon, 21 Dec 2026 12:01:00 GMT"
    assert _common.retry_after_seconds(when, now=NOW) == 60.0


def test_certificate_and_destination_errors_are_permanent_others_retry():
    verify = ssl.SSLCertVerificationError(1, "verify failed")
    verify.verify_message = "self-signed certificate"
    assert isinstance(_common.connection_error(verify, "x"), sdk.PermanentDeliveryError)
    assert isinstance(
        _common.connection_error(PermissionError("local"), "x"), sdk.PermanentDeliveryError
    )
    assert isinstance(
        _common.connection_error(ConnectionRefusedError(111, "refused"), "x"),
        sdk.RetryableDeliveryError,
    )
    assert isinstance(_common.connection_error(TimeoutError(), "x"), sdk.RetryableDeliveryError)


def test_a_certificate_error_wrapped_by_httpx_is_still_permanent():
    """httpx.ConnectError wraps httpcore.ConnectError, which wraps the SSL error."""
    import httpcore

    verify = ssl.SSLCertVerificationError(1, "verify failed")
    verify.verify_message = "self-signed certificate"
    inner = httpcore.ConnectError("verify failed")
    inner.__cause__ = verify
    outer = httpx.ConnectError("verify failed")
    outer.__cause__ = inner

    error = _common.connection_error(outer, "https")

    assert isinstance(error, sdk.PermanentDeliveryError)
    assert "self-signed certificate" in str(error)
    timeout = httpx.ConnectTimeout("slow")
    assert isinstance(_common.connection_error(timeout, "x"), sdk.RetryableDeliveryError)
    assert "timed out" in str(_common.connection_error(timeout, "x"))


def _handshake_error(received: bytes = b"", *, closed: bool = False) -> ssl.SSLError:
    """The error a TLS client raises after ``received``, and a hang-up when ``closed``."""
    incoming = ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(
        incoming, ssl.MemoryBIO(), server_hostname="siem.example"
    )
    incoming.write(received)
    if closed:
        incoming.write_eof()
    with pytest.raises(ssl.SSLError) as caught:
        client.do_handshake()
    return caught.value


def _raised_over(outer: BaseException, *behind: BaseException) -> BaseException:
    """``outer`` with the exceptions it was raised over, as a TLS connection leaves them."""
    current = outer
    for item in behind:
        current.__context__ = item
        current = item
    return outer


@pytest.mark.parametrize("outer", [httpx.ReadTimeout("slow"), httpx.ConnectTimeout("slow")])
def test_a_timeout_on_a_tls_connection_is_retried(outer):
    """TLS waits for data by raising SSLWantReadError, so a timeout has one behind it."""
    waiting = _handshake_error()
    assert isinstance(waiting, ssl.SSLWantReadError)

    error = _common.connection_error(_raised_over(outer, TimeoutError(), waiting), "https")

    assert isinstance(error, sdk.RetryableDeliveryError)
    assert str(error) == "https: timed out"


def test_a_receiver_that_hangs_up_in_the_tls_handshake_is_retried():
    """A receiver or load balancer that is restarting does this."""
    hung_up = _handshake_error(closed=True)

    error = _common.connection_error(_raised_over(httpx.ConnectError(""), hung_up), "https")

    assert isinstance(error, sdk.RetryableDeliveryError)
    assert str(error) == "https: the receiver closed the TLS connection"


def test_a_receiver_that_does_not_speak_tls_is_permanent():
    plain_text = _handshake_error(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    error = _common.connection_error(_raised_over(httpx.ConnectError(""), plain_text), "https")

    assert isinstance(error, sdk.PermanentDeliveryError)
    assert "TLS failed" in str(error)


def test_only_https_urls_without_credentials_are_accepted():
    assert _common.https_url({"url": "https://siem.example:8443/in"})[1:] == ("siem.example", 8443)
    with pytest.raises(ValueError, match="https://"):
        _common.https_url({"url": "http://siem.example"})
    with pytest.raises(ValueError, match="credentials"):
        _common.https_url({"url": "https://user:pw@siem.example"})


# ---------------------------------------------------------------------------
# Syslog
# ---------------------------------------------------------------------------


def test_a_syslog_message_is_rfc5424_with_octet_counting():
    event = _event(7, body='{"name":"edge-1 ü"}'.encode(), event_type="authz.denied")
    frame = syslog.format_message(event, facility=13, hostname="prod eu", app_name="hegemony")

    length, _, message = frame.partition(b" ")
    assert int(length) == len(message)
    text = message.decode()
    # PRI = 13 * 8 + 4 (warning)
    assert text.startswith("<108>1 2026-12-21T12:00:00.000000Z prodeu hegemony - authz.denied ")
    assert '[hegemony@32473 seq="7" id="00000000-0000-0000-0000-000000000007"]' in text
    assert text.endswith('{"name":"edge-1 ü"}')


async def _receiver() -> tuple[asyncio.Server, int, list[bytes]]:
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.read())
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, received


async def test_syslog_over_tcp_delivers_every_event_in_order():
    server, port, received = await _receiver()
    services = FakeServices()
    async with server:
        ack = await syslog.send_batch(
            _ctx({"host": "127.0.0.1", "port": port, "transport": "tcp"}, services),
            _batch(1, 2, 3),
        )
        for _ in range(50):
            if received:
                break
            await asyncio.sleep(0.01)

    assert ack.accepted == 3
    assert services.checked == [("127.0.0.1", port)]
    data = received[0]
    seqs = []
    while data:
        length, _, rest = data.partition(b" ")
        message, data = rest[: int(length)], rest[int(length) :]
        seqs.append(json.loads(message.rsplit(b"] ", 1)[1])["seq"])
    assert seqs == [1, 2, 3]


async def test_syslog_retries_when_the_receiver_is_down():
    server, port, _ = await _receiver()
    server.close()
    await server.wait_closed()

    with pytest.raises(sdk.RetryableDeliveryError):
        await syslog.send_batch(
            _ctx({"host": "127.0.0.1", "port": port, "transport": "tcp"}), _batch(1)
        )


async def test_syslog_connects_to_the_vetted_address_and_tries_the_next(monkeypatch):
    server, port, received = await _receiver()
    dialled: list[tuple[str, str | None]] = []
    real_open = asyncio.open_connection

    async def open_connection(host, port, *, ssl=None, server_hostname=None):
        dialled.append((host, server_hostname))
        return await real_open(host, port, ssl=ssl, server_hostname=server_hostname)

    monkeypatch.setattr(syslog.asyncio, "open_connection", open_connection)
    # 192.0.2.1 is TEST-NET-1, nothing answers; the dial times out quickly.
    monkeypatch.setattr(syslog, "CONNECT_TIMEOUT_SECONDS", 0.2)
    services = FakeServices(addresses=["192.0.2.1", "127.0.0.1"])
    async with server:
        ack = await syslog.send_batch(
            _ctx({"host": "siem.example", "port": port, "transport": "tcp"}, services), _batch(1)
        )

    assert ack.accepted == 1
    assert [host for host, _ in dialled] == ["192.0.2.1", "127.0.0.1"]
    assert services.checked == [("siem.example", port)]


async def test_syslog_aborts_a_receiver_that_stops_reading(monkeypatch):
    accepted = asyncio.Event()
    release = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted.set()
        await release.wait()  # never reads
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(syslog, "WRITE_TIMEOUT_SECONDS", 0.3)
    big = sdk.AuditEventBatch(
        events=(_event(1, body=b"x" * 32_000_000),),
        format=sdk.EventFormat.HEGEMONY_JSON,
        content_type="application/json",
    )
    async with server:
        with pytest.raises(sdk.RetryableDeliveryError, match="timed out"):
            async with asyncio.timeout(5):
                await syslog.send_batch(
                    _ctx({"host": "127.0.0.1", "port": port, "transport": "tcp"}), big
                )
        assert accepted.is_set()
        release.set()


async def test_syslog_retries_a_name_that_does_not_resolve():
    class Unresolved(FakeServices):
        async def resolve_destination(self, host, port):
            raise OSError(f"Cannot resolve {host}: Name or service not known")

    with pytest.raises(sdk.RetryableDeliveryError):
        await syslog.send_batch(
            _ctx({"host": "siem.example", "transport": "tcp"}, Unresolved()), _batch(1)
        )


async def test_syslog_refused_destination_and_bad_config_are_permanent():
    with pytest.raises(sdk.PermanentDeliveryError, match="local or metadata"):
        await syslog.send_batch(
            _ctx({"host": "localhost", "transport": "tcp"}, FakeServices(refuse=True)), _batch(1)
        )
    with pytest.raises(sdk.PermanentDeliveryError, match="tls or tcp"):
        await syslog.check(_ctx({"host": "siem", "transport": "udp"}))
    with pytest.raises(sdk.PermanentDeliveryError, match="'host' is required"):
        await syslog.check(_ctx({}))


# ---------------------------------------------------------------------------
# HTTPS
# ---------------------------------------------------------------------------


@pytest.fixture
def http(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[[Callable[[httpx.Request], httpx.Response]], list[httpx.Request]]:
    """Route the sinks' HTTP clients to a handler; returns the requests seen."""

    def install(handler: Callable[[httpx.Request], httpx.Response]) -> list[httpx.Request]:
        seen: list[httpx.Request] = []

        def record(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return handler(request)

        real = httpx.AsyncClient

        def client(**kwargs: Any) -> httpx.AsyncClient:
            kwargs.pop("verify", None)
            return real(transport=httpx.MockTransport(record), **kwargs)

        monkeypatch.setattr(https.httpx, "AsyncClient", client)
        monkeypatch.setattr(otlp.httpx, "AsyncClient", client)
        return seen

    return install


def _body(request: httpx.Request) -> bytes:
    content = request.content
    return (
        gzip.decompress(content) if request.headers.get("Content-Encoding") == "gzip" else content
    )


TOKEN = "{{ env('SIEM_TOKEN') }}"
SECRETS = FakeServices({TOKEN: "s3cret"})


async def test_https_posts_gzip_ndjson_with_the_token(http):
    seen = http(lambda request: httpx.Response(200))
    config = {"url": "https://siem.example/in", "token": TOKEN}

    ack = await https.send_batch(_ctx(config, SECRETS), _batch(1, 2))

    assert ack.accepted == 2
    request = seen[0]
    assert request.headers["Authorization"] == "Bearer s3cret"
    assert request.headers["Content-Type"] == "application/x-ndjson"
    assert request.headers["X-Hegemony-Instance"] == "prod-eu"
    assert [json.loads(line)["seq"] for line in _body(request).splitlines()] == [1, 2]


async def test_cloudevents_go_as_a_batch_array(http):
    seen = http(lambda request: httpx.Response(202))
    config = {"url": "https://siem.example/in", "gzip": False}

    await https.send_batch(_ctx(config), _batch(1, 2, fmt=sdk.EventFormat.CLOUDEVENTS_JSON))

    assert seen[0].headers["Content-Type"] == "application/cloudevents-batch+json"
    assert [item["seq"] for item in json.loads(seen[0].content)] == [1, 2]


@pytest.mark.parametrize(
    ("status", "headers", "error", "retry_after"),
    [
        (503, {"Retry-After": "120"}, sdk.RetryableDeliveryError, 120.0),
        (429, {}, sdk.RetryableDeliveryError, None),
        (401, {}, sdk.PermanentDeliveryError, None),
        (404, {}, sdk.PermanentDeliveryError, None),
    ],
)
async def test_https_answers_map_to_retry_or_permanent(http, status, headers, error, retry_after):
    http(lambda request: httpx.Response(status, headers=headers, text="nope"))

    with pytest.raises(error) as caught:
        await https.send_batch(_ctx({"url": "https://siem.example/in"}), _batch(1))

    assert f"HTTP {status}" in str(caught.value)
    if retry_after is not None:
        assert caught.value.retry_after == retry_after


async def test_https_connects_to_the_vetted_address_and_keeps_the_name(http):
    seen = http(lambda request: httpx.Response(200))
    services = FakeServices(addresses=["2001:db8::5"])

    await https.send_batch(_ctx({"url": "https://siem.example:8443/in?x=1"}, services), _batch(1))

    request = seen[0]
    assert str(request.url) == "https://[2001:db8::5]:8443/in?x=1"
    assert request.headers["Host"] == "siem.example:8443"
    assert request.extensions["sni_hostname"] == "siem.example"
    assert services.checked == [("siem.example", 8443)]


async def test_https_tries_the_next_address_when_one_refuses(http):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "192.0.2.10":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200)

    seen = http(handler)
    services = FakeServices(addresses=["192.0.2.10", "192.0.2.11"])

    ack = await https.send_batch(_ctx({"url": "https://siem.example/in"}, services), _batch(1))

    assert ack.accepted == 1
    assert [request.url.host for request in seen] == ["192.0.2.10", "192.0.2.11"]


async def test_https_tries_the_next_address_when_one_times_out(http):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "192.0.2.10":
            raise httpx.ConnectTimeout("no answer", request=request)
        return httpx.Response(200)

    seen = http(handler)
    services = FakeServices(addresses=["192.0.2.10", "192.0.2.11"])

    await https.send_batch(_ctx({"url": "https://siem.example/in"}, services), _batch(1))

    assert [request.url.host for request in seen] == ["192.0.2.10", "192.0.2.11"]


async def test_a_read_timeout_is_not_sent_again_to_another_address(http):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    seen = http(handler)
    services = FakeServices(addresses=["192.0.2.10", "192.0.2.11"])

    with pytest.raises(sdk.RetryableDeliveryError, match="timed out"):
        await https.send_batch(_ctx({"url": "https://siem.example/in"}, services), _batch(1))
    assert len(seen) == 1  # the request may have arrived; the dispatcher retries it


async def test_https_untrusted_certificate_is_permanent_and_not_retried_elsewhere(http):
    def handler(request: httpx.Request) -> httpx.Response:
        verify = ssl.SSLCertVerificationError(1, "verify failed")
        verify.verify_message = "certificate has expired"
        raise httpx.ConnectError("verify failed", request=request) from verify

    seen = http(handler)
    services = FakeServices(addresses=["192.0.2.10", "192.0.2.11"])

    with pytest.raises(sdk.PermanentDeliveryError, match="certificate has expired"):
        await https.send_batch(_ctx({"url": "https://siem.example/in"}, services), _batch(1))
    with pytest.raises(sdk.PermanentDeliveryError, match="certificate has expired"):
        await https.check(_ctx({"url": "https://siem.example/in"}, services))
    assert len(seen) == 2  # one per call: the second address shares the certificate


async def test_https_errors_never_quote_the_receivers_text(http):
    echo = {"error": {"type": "mapper_parsing_exception", "reason": "bad value [hunter2]"}}
    answers = [
        httpx.Response(400, json=echo),
        httpx.Response(500, text="echo of the request: hunter2"),
    ]
    http(lambda request: answers.pop(0))

    with pytest.raises(sdk.PermanentDeliveryError) as caught:
        await https.send_batch(_ctx({"url": "https://siem.example/in"}), _batch(1))
    assert str(caught.value) == "https: HTTP 400 Bad Request (mapper_parsing_exception)"

    with pytest.raises(sdk.RetryableDeliveryError) as caught:
        await https.send_batch(_ctx({"url": "https://siem.example/in"}), _batch(1))
    assert str(caught.value) == "https: HTTP 500 Internal Server Error"


async def test_the_receivers_own_reason_phrase_is_not_quoted(http):
    phrase = {"reason_phrase": b"bad value hunter2"}
    http(lambda request: httpx.Response(400, extensions=phrase))

    with pytest.raises(sdk.PermanentDeliveryError) as caught:
        await https.send_batch(_ctx({"url": "https://siem.example/in"}), _batch(1))

    assert str(caught.value) == "https: HTTP 400 Bad Request"


async def test_https_connection_failure_retries(http):
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    http(refuse)

    with pytest.raises(sdk.RetryableDeliveryError):
        await https.send_batch(_ctx({"url": "https://siem.example/in"}), _batch(1))


async def test_https_refuses_plain_tokens_and_local_destinations(http):
    http(lambda request: httpx.Response(200))

    with pytest.raises(sdk.PermanentDeliveryError, match="secret reference"):
        await https.send_batch(_ctx({"url": "https://siem.example", "token": "s3cret"}), _batch(1))
    with pytest.raises(sdk.PermanentDeliveryError, match="local or metadata"):
        await https.send_batch(
            _ctx({"url": "https://siem.example"}, FakeServices(refuse=True)), _batch(1)
        )


async def test_splunk_preset_wraps_each_event_for_hec(http):
    seen = http(lambda request: httpx.Response(200, json={"text": "Success", "code": 0}))
    config = presets.splunk_hec_config(
        {"url": "https://splunk.example:8088", "token": TOKEN, "index": "audit"}
    )

    await https.send_batch(_ctx(config, SECRETS), _batch(1, 2))

    request = seen[0]
    assert str(request.url) == "https://192.0.2.10:8088/services/collector/event"
    assert request.headers["Host"] == "splunk.example:8088"
    assert request.headers["Authorization"] == "Splunk s3cret"
    events = [json.loads(line) for line in _body(request).splitlines()]
    assert events[0] == {
        "time": NOW.timestamp(),
        "host": "prod-eu",
        "index": "audit",
        "source": "hegemony",
        "sourcetype": "hegemony:audit",
        "event": {"seq": 1},
    }


async def test_elastic_preset_bulk_creates_by_id_and_counts_duplicates_as_stored(http):
    answer = {
        "errors": True,
        "items": [
            {"create": {"status": 201}},
            {"create": {"status": 409, "error": {"reason": "version conflict"}}},
            {"create": {"status": 400, "error": {"type": "mapper_parsing_exception"}}},
        ],
    }
    seen = http(lambda request: httpx.Response(200, json=answer))
    config = presets.elastic_config({"url": "https://elastic.example:9200", "api_key": TOKEN})

    with pytest.raises(sdk.PermanentDeliveryError, match="mapper_parsing") as caught:
        await https.send_batch(_ctx(config, SECRETS), _batch(1, 2, 3))

    assert caught.value.accepted == 2
    request = seen[0]
    assert str(request.url) == "https://192.0.2.10:9200/_bulk"
    assert request.headers["Host"] == "elastic.example:9200"
    assert request.headers["Authorization"] == "ApiKey s3cret"
    lines = [json.loads(line) for line in _body(request).splitlines()]
    assert lines[0] == {
        "create": {
            "_index": "logs-hegemony.audit-default",
            "_id": "00000000-0000-0000-0000-000000000001",
        }
    }
    assert lines[1] == {"@timestamp": "2026-12-21T12:00:00Z", "seq": 1}


async def test_elastic_retries_from_the_first_overloaded_item(http):
    answer = {"errors": True, "items": [{"create": {"status": 201}}, {"create": {"status": 429}}]}
    http(lambda request: httpx.Response(200, json=answer))
    config = presets.elastic_config({"url": "https://elastic.example", "api_key": TOKEN})

    with pytest.raises(sdk.RetryableDeliveryError) as caught:
        await https.send_batch(_ctx(config, SECRETS), _batch(1, 2))

    assert caught.value.accepted == 1


async def test_elastic_item_errors_name_the_type_not_the_reason(http):
    item = {
        "status": 400,
        "error": {
            "type": "document_parsing_exception",
            "reason": "failed to parse field [target] with value [hunter2]",
        },
    }
    answer = {"errors": True, "items": [{"create": {"status": 201}}, {"create": item}]}
    http(lambda request: httpx.Response(200, json=answer))
    config = presets.elastic_config({"url": "https://elastic.example", "api_key": TOKEN})

    with pytest.raises(sdk.PermanentDeliveryError) as caught:
        await https.send_batch(_ctx(config, SECRETS), _batch(1, 2))

    assert caught.value.accepted == 1
    assert "document_parsing_exception" in str(caught.value)
    assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize(
    "answer",
    [
        {},
        [],
        {"errors": "yes"},
        {"errors": True},
        {"errors": True, "items": [{"create": {"status": 201}}, {"create": {"status": "busy"}}]},
        {"errors": True, "items": [{"create": {"status": 201}}, {"create": None}]},
    ],
)
async def test_an_answer_that_is_not_a_bulk_answer_is_retried(http, answer):
    http(lambda request: httpx.Response(200, json=answer))
    config = presets.elastic_config({"url": "https://elastic.example", "api_key": TOKEN})

    with pytest.raises(sdk.RetryableDeliveryError) as caught:
        await https.send_batch(_ctx(config, SECRETS), _batch(1, 2))

    # Confirmed items before the malformed one still count.
    assert caught.value.accepted == (1 if "items" in str(answer) else 0)


async def test_an_unsafe_bulk_error_type_is_left_out(http):
    item = {"status": 400, "error": {"type": "bad value [hunter2]"}}
    answer = {"errors": True, "items": [{"create": item}]}
    http(lambda request: httpx.Response(200, json=answer))
    config = presets.elastic_config({"url": "https://elastic.example", "api_key": TOKEN})

    with pytest.raises(sdk.PermanentDeliveryError) as caught:
        await https.send_batch(_ctx(config, SECRETS), _batch(1))

    assert str(caught.value) == "https: Elasticsearch refused an event: status 400"


def test_presets_refuse_a_path_or_a_bad_index():
    with pytest.raises(ValueError, match="without a path or query"):
        presets.splunk_hec_config({"url": "https://splunk.example/services", "token": TOKEN})
    with pytest.raises(ValueError, match="lower-case"):
        presets.elastic_config({"url": "https://e.example", "api_key": TOKEN, "index": "Audit"})
    for url in (
        "https://e.example?pipeline=audit",
        "https://e.example#x",
        "https://e.example?",
        "https://e.example#",
    ):
        with pytest.raises(ValueError, match="without a path or query"):
            presets.elastic_config({"url": url, "api_key": TOKEN})
        with pytest.raises(ValueError, match="without a path or query"):
            presets.splunk_hec_config({"url": url, "token": TOKEN})


async def test_https_check_fails_on_refused_credentials(http):
    http(lambda request: httpx.Response(403))

    with pytest.raises(sdk.PermanentDeliveryError, match="credentials refused"):
        await https.check(_ctx({"url": "https://siem.example/in"}))


# ---------------------------------------------------------------------------
# OTLP
# ---------------------------------------------------------------------------


async def test_otlp_sends_one_log_record_per_event(http):
    seen = http(lambda request: httpx.Response(200, json={}))
    config = {"url": "https://collector.example:4318/v1/logs", "token": TOKEN, "gzip": False}

    ack = await otlp.send_batch(_ctx(config, SECRETS), _batch(4, 5))

    assert ack.accepted == 2
    assert str(seen[0].url) == "https://192.0.2.10:4318/v1/logs"
    assert seen[0].headers["Host"] == "collector.example:4318"
    assert seen[0].extensions["sni_hostname"] == "collector.example"
    payload = json.loads(seen[0].content)
    resource = payload["resourceLogs"][0]
    attributes = {a["key"]: a["value"] for a in resource["resource"]["attributes"]}
    assert attributes["service.instance.id"] == {"stringValue": "prod-eu"}
    records = resource["scopeLogs"][0]["logRecords"]
    assert [json.loads(r["body"]["stringValue"])["seq"] for r in records] == [4, 5]
    assert records[0]["severityNumber"] == 13
    assert records[0]["timeUnixNano"] == str(int(NOW.timestamp()) * 1_000_000_000)
    assert {"key": "hegemony.audit.seq", "value": {"intValue": "4"}} in records[0]["attributes"]


async def test_otlp_partial_rejection_confirms_nothing(http):
    answer = {"partialSuccess": {"rejectedLogRecords": "1", "errorMessage": "bad hunter2"}}
    http(lambda request: httpx.Response(200, json=answer))
    config = {"url": "https://collector.example:4318/v1/logs", "token": TOKEN, "gzip": False}

    with pytest.raises(sdk.PermanentDeliveryError) as caught:
        await otlp.send_batch(_ctx(config, SECRETS), _batch(4, 5))

    assert caught.value.accepted == 0
    assert str(caught.value) == "otlp: the collector rejected 1 of 2 records"


@pytest.mark.parametrize(
    ("status", "error"),
    [(503, sdk.RetryableDeliveryError), (400, sdk.PermanentDeliveryError)],
)
async def test_otlp_answers_map_to_retry_or_permanent(http, status, error):
    http(lambda request: httpx.Response(status, json={"code": 3, "message": "echo: hunter2"}))

    with pytest.raises(error) as caught:
        await otlp.send_batch(_ctx({"url": "https://collector.example/v1/logs"}), _batch(1))

    assert f"HTTP {status}" in str(caught.value)
    assert "(3)" in str(caught.value)
    assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (503, sdk.RetryableDeliveryError),
        (429, sdk.RetryableDeliveryError),
        (401, sdk.PermanentDeliveryError),
    ],
)
async def test_otlp_check_classifies_answers_like_a_send(http, status, error):
    http(lambda request: httpx.Response(status, headers={"Retry-After": "30"}))

    with pytest.raises(error) as caught:
        await otlp.check(_ctx({"url": "https://collector.example/v1/logs"}))

    if error is sdk.RetryableDeliveryError:
        assert caught.value.retry_after == 30.0


def test_timestamps_keep_microseconds():
    event = _event(1, time=NOW + timedelta(microseconds=123456))
    record = otlp._record(event)
    assert record["timeUnixNano"].endswith("123456000")
