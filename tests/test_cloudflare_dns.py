from __future__ import annotations

import json
from dataclasses import dataclass

import dns.asyncresolver
import dns.resolver
import httpx
import pytest

from certguard.controller.dns import (
    CloudflareDnsSolver,
    DnsApiError,
    DnsConfigError,
    DnsRecordRef,
    DnsSolverError,
    normalize_dns_name,
    unquote_txt_value,
)

SECRET_TOKEN = "cf-super-secret-token-xyz-987654"
ZONE_ID = "zone-example-123"
CHALLENGE_NAME = "_acme-challenge.app.example.com"


@dataclass
class RecordedRequest:
    method: str
    path: str
    params: dict[str, str]
    body: dict[str, object] | None
    auth: str | None


def test_error_hierarchy() -> None:
    assert issubclass(DnsConfigError, DnsSolverError)
    assert issubclass(DnsApiError, DnsSolverError)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  _ACME-Challenge.Example.COM.  ", "_acme-challenge.example.com"),
        ("example.com...", "example.com"),
        ("a.b.example.com", "a.b.example.com"),
    ],
)
def test_normalize_dns_name_valid(raw: str, expected: str) -> None:
    assert normalize_dns_name(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "...", "bad name.example.com", "a\tb.com"])
def test_normalize_dns_name_rejects_invalid(raw: str) -> None:
    with pytest.raises(DnsConfigError):
        normalize_dns_name(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("plain-token", "plain-token"),
        ('"quoted-token"', "quoted-token"),
        (r'"has \"quote\" and \\slash\\"', 'has "quote" and \\slash\\'),
        (r'"trailing-slash\\"', "trailing-slash\\"),
        (r'unquoted \"keeps\" \\backslashes', r'unquoted \"keeps\" \\backslashes'),
        ('""', ""),
        ('"', '"'),
    ],
)
def test_unquote_txt_value(raw: str, expected: str) -> None:
    assert unquote_txt_value(raw) == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"api_token": ""},
        {"api_token": "   "},
        {"api_token": SECRET_TOKEN, "ttl": 0},
        {"api_token": SECRET_TOKEN, "ttl": -10},
        {"api_token": SECRET_TOKEN, "ttl": True},
        {"api_token": SECRET_TOKEN, "timeout": 0},
        {"api_token": SECRET_TOKEN, "timeout": float("inf")},
        {"api_token": SECRET_TOKEN, "base_url": "ftp://api.cloudflare.com"},
        {"api_token": SECRET_TOKEN, "base_url": "https://api.cloudflare.com?foo=1"},
        {"api_token": SECRET_TOKEN, "zone_id": "  "},
    ],
)
def test_config_validation_rejects_bad_inputs(kwargs: dict[str, object]) -> None:
    with pytest.raises(DnsConfigError):
        CloudflareDnsSolver(**kwargs)  # type: ignore[arg-type]


def test_config_rejects_both_http_client_and_transport() -> None:
    client = httpx.AsyncClient()
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"success": True}))
    with pytest.raises(DnsConfigError):
        CloudflareDnsSolver(SECRET_TOKEN, http_client=client, transport=transport)


def test_repr_and_errors_never_expose_api_token() -> None:
    solver = CloudflareDnsSolver(SECRET_TOKEN, zone_id=ZONE_ID)
    assert SECRET_TOKEN not in repr(solver)


async def test_api_error_redacts_echoed_token() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={
                "success": False,
                "errors": [{"code": 10000, "message": f"Invalid token {SECRET_TOKEN}"}],
            },
        )

    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        zone_id=ZONE_ID,
        transport=httpx.MockTransport(handler),
    ) as solver:
        with pytest.raises(DnsApiError) as exc_info:
            await solver.present(CHALLENGE_NAME, "token-1")

    assert SECRET_TOKEN not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


async def test_present_is_additive_and_preserves_sibling_txt_record() -> None:
    records: list[dict[str, object]] = [
        {"id": "rec-sibling", "type": "TXT", "name": CHALLENGE_NAME, "content": '"sibling-value"'},
    ]
    seen: list[RecordedRequest] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append(
            RecordedRequest(
                method=request.method,
                path=request.url.path,
                params=dict(request.url.params),
                body=body,
                auth=request.headers.get("Authorization"),
            )
        )
        if request.method == "GET" and request.url.path == f"/client/v4/zones/{ZONE_ID}/dns_records":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": list(records),
                    "result_info": {"page": 1, "total_pages": 1},
                },
            )
        if request.method == "POST" and request.url.path == f"/client/v4/zones/{ZONE_ID}/dns_records":
            assert isinstance(body, dict)
            new_rec = {"id": "rec-new", **body}
            records.append(new_rec)
            return httpx.Response(200, json={"success": True, "result": new_rec})
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        zone_id=ZONE_ID,
        ttl=120,
        transport=httpx.MockTransport(handler),
    ) as solver:
        ref = await solver.present(f"  {CHALLENGE_NAME.upper()}. ", "new-token-value")

    assert ref == DnsRecordRef(
        zone_id=ZONE_ID,
        record_id="rec-new",
        record_name=CHALLENGE_NAME,
        record_value="new-token-value",
    )
    assert [r.method for r in seen] == ["GET", "POST"]
    assert all(r.auth == f"Bearer {SECRET_TOKEN}" for r in seen)
    assert seen[0].params == {
        "type": "TXT",
        "name": CHALLENGE_NAME,
        "per_page": "100",
        "page": "1",
    }
    assert seen[1].body == {
        "type": "TXT",
        "name": CHALLENGE_NAME,
        "content": "new-token-value",
        "ttl": 120,
    }
    assert [r["id"] for r in records] == ["rec-sibling", "rec-new"]
    assert records[0]["content"] == '"sibling-value"'


async def test_present_is_idempotent_across_pagination() -> None:
    pages = {
        1: {
            "success": True,
            "result": [
                {"id": "rec-p1", "type": "TXT", "name": CHALLENGE_NAME, "content": '"other-1"'},
            ],
            "result_info": {"page": 1, "total_pages": 2},
        },
        2: {
            "success": True,
            "result": [
                {"id": "rec-p2", "type": "TXT", "name": CHALLENGE_NAME, "content": '"dup-value"'},
            ],
            "result_info": {"page": 2, "total_pages": 2},
        },
    }
    methods_and_pages: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods_and_pages.append((request.method, request.url.params.get("page")))
        if request.method == "GET":
            page = int(request.url.params["page"])
            return httpx.Response(200, json=pages[page])
        raise AssertionError(f"unexpected write request: {request.method} {request.url}")

    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        zone_id=ZONE_ID,
        transport=httpx.MockTransport(handler),
    ) as solver:
        ref = await solver.present(CHALLENGE_NAME, "dup-value")

    assert ref == DnsRecordRef(
        zone_id=ZONE_ID,
        record_id="rec-p2",
        record_name=CHALLENGE_NAME,
        record_value="dup-value",
    )
    assert methods_and_pages == [("GET", "1"), ("GET", "2")]


async def test_cleanup_deletes_only_target_and_ignores_404_and_81044() -> None:
    records = {"rec-sibling": "keep", "rec-target": "delete-me"}
    deleted_paths: list[str] = []
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        assert request.method == "DELETE"
        deleted_paths.append(request.url.path)
        call_count += 1
        rec_id = request.url.path.rsplit("/", 1)[-1]
        if call_count == 1:
            records.pop(rec_id, None)
            return httpx.Response(200, json={"success": True, "result": {"id": rec_id}})
        if call_count == 2:
            return httpx.Response(404)
        return httpx.Response(
            400,
            json={
                "success": False,
                "errors": [{"code": 81044, "message": "Record does not exist."}],
            },
        )

    ref = DnsRecordRef(
        zone_id=ZONE_ID,
        record_id="rec-target",
        record_name=CHALLENGE_NAME,
        record_value="delete-me",
    )
    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        zone_id=ZONE_ID,
        transport=httpx.MockTransport(handler),
    ) as solver:
        await solver.cleanup(ref)
        await solver.cleanup(ref)
        await solver.cleanup(ref)

    assert deleted_paths == [f"/client/v4/zones/{ZONE_ID}/dns_records/rec-target"] * 3
    assert records == {"rec-sibling": "keep"}


async def test_zone_auto_resolution_walks_labels_and_caches_suffix() -> None:
    zone_queries: list[str] = []
    created: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/client/v4/zones":
            name = request.url.params["name"]
            zone_queries.append(name)
            assert request.url.params["status"] == "active"
            if name == "example.com":
                return httpx.Response(200, json={"success": True, "result": [{"id": ZONE_ID}]})
            return httpx.Response(200, json={"success": True, "result": []})
        if request.method == "GET" and request.url.path == f"/client/v4/zones/{ZONE_ID}/dns_records":
            return httpx.Response(
                200,
                json={"success": True, "result": [], "result_info": {"total_pages": 1}},
            )
        if request.method == "POST" and request.url.path == f"/client/v4/zones/{ZONE_ID}/dns_records":
            body = json.loads(request.content.decode("utf-8"))
            created.append(body["name"])
            return httpx.Response(
                200,
                json={"success": True, "result": {"id": f"rec-{len(created)}"}},
            )
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        transport=httpx.MockTransport(handler),
    ) as solver:
        await solver.present("_acme-challenge.a.example.com", "val-a")
        await solver.present("_acme-challenge.b.example.com", "val-b")

    assert zone_queries == [
        "_acme-challenge.a.example.com",
        "a.example.com",
        "example.com",
        "_acme-challenge.b.example.com",
        "b.example.com",
    ]
    assert created == [
        "_acme-challenge.a.example.com",
        "_acme-challenge.b.example.com",
    ]


async def test_verify_propagation_checks_exact_unquoted_match() -> None:
    queried_names: list[str] = []

    async def lookup(name: str) -> list[str]:
        queried_names.append(name)
        return ['"sibling-value"', '"exact-token"', "prefix-exact-token-suffix"]

    solver = CloudflareDnsSolver(SECRET_TOKEN, zone_id=ZONE_ID, txt_lookup=lookup)

    assert await solver.verify_propagation(f"{CHALLENGE_NAME.upper()}.", "exact-token") is True
    assert await solver.verify_propagation(CHALLENGE_NAME, "exact-toke") is False
    assert await solver.verify_propagation(CHALLENGE_NAME, "missing-token") is False
    assert queried_names == [CHALLENGE_NAME] * 3


async def test_caller_owned_http_client_is_not_closed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"success": True, "result": [], "result_info": {"total_pages": 1}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        async with CloudflareDnsSolver(
            SECRET_TOKEN,
            zone_id=ZONE_ID,
            http_client=client,
        ) as solver:
            await solver.cleanup(
                DnsRecordRef(
                    zone_id=ZONE_ID,
                    record_id="rec-1",
                    record_name=CHALLENGE_NAME,
                    record_value="v",
                )
            )
        assert client.is_closed is False


@pytest.mark.parametrize(
    "exc_cls",
    [
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
    ],
)
async def test_default_txt_lookup_handles_resolver_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[Exception],
) -> None:
    async def failing_resolve(self: object, *args: object, **kwargs: object) -> object:
        raise exc_cls()

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", failing_resolve)
    solver = CloudflareDnsSolver(
        SECRET_TOKEN,
        zone_id=ZONE_ID,
        nameservers=["192.0.2.1"],
    )
    assert await solver.verify_propagation(CHALLENGE_NAME, "token-value") is False


async def test_zone_auto_resolution_prefers_more_specific_zone_over_cached_parent() -> None:
    zones = {
        "example.com": "zone-parent",
        "sub.example.com": "zone-sub",
    }
    post_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/client/v4/zones":
            name = request.url.params["name"]
            zone_id = zones.get(name)
            result = [{"id": zone_id}] if zone_id is not None else []
            return httpx.Response(200, json={"success": True, "result": result})
        if request.method == "GET" and request.url.path.endswith("/dns_records"):
            return httpx.Response(
                200,
                json={"success": True, "result": [], "result_info": {"total_pages": 1}},
            )
        if request.method == "POST" and request.url.path.endswith("/dns_records"):
            post_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={"success": True, "result": {"id": f"rec-{len(post_paths)}"}},
            )
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    async with CloudflareDnsSolver(
        SECRET_TOKEN,
        transport=httpx.MockTransport(handler),
    ) as solver:
        ref_parent = await solver.present("_acme-challenge.example.com", "v1")
        ref_sub = await solver.present("_acme-challenge.sub.example.com", "v2")

    assert ref_parent.zone_id == "zone-parent"
    assert ref_sub.zone_id == "zone-sub"
    assert post_paths == [
        "/client/v4/zones/zone-parent/dns_records",
        "/client/v4/zones/zone-sub/dns_records",
    ]
