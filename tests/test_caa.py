from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from certguard.controller.dns import (
    CaaLookupError,
    CaaQueryResponse,
    check_caa_preflight,
    parse_caa_value,
)
from certguard.controller.dns.caa import CaaInvalidInputError

ACCOUNT_URI = "https://acme-v02.api.letsencrypt.org/acme/acct/123456"


def _make_resolver(
    mapping: dict[str, CaaQueryResponse],
) -> tuple[list[str], Callable[[str], Awaitable[CaaQueryResponse]]]:
    queries: list[str] = []

    async def resolver(domain: str) -> CaaQueryResponse:
        queries.append(domain)
        return mapping.get(domain, CaaQueryResponse(records=()))

    return queries, resolver


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("letsencrypt.org", ("letsencrypt.org", ())),
        ("  LETSENCRYPT.ORG. ; ", ("letsencrypt.org", ())),
        (";", ("", ())),
        (
            "letsencrypt.org; validationmethods=dns-01; accounturi=https://acme.test/1",
            (
                "letsencrypt.org",
                (
                    ("validationmethods", "dns-01"),
                    ("accounturi", "https://acme.test/1"),
                ),
            ),
        ),
    ],
)
def test_parse_caa_value(
    raw: str,
    expected: tuple[str, tuple[tuple[str, str], ...]],
) -> None:
    assert parse_caa_value(raw) == expected


async def test_no_caa_allows_issuance_and_dnssec_controls_guidance() -> None:
    _, unsigned_resolver = _make_resolver({})
    unsigned = await check_caa_preflight("app.example.com", resolver=unsigned_resolver)
    assert unsigned.allowed is True
    assert unsigned.dnssec_active is False
    assert unsigned.matched_domain is None
    assert unsigned.effective_tag is None
    assert unsigned.guidance == ()

    _, signed_resolver = _make_resolver(
        {
            "app.example.com": CaaQueryResponse(records=(), dnssec_authenticated=True),
            "example.com": CaaQueryResponse(records=(), dnssec_authenticated=True),
            "com": CaaQueryResponse(records=(), dnssec_authenticated=True),
        }
    )
    signed = await check_caa_preflight(
        "app.example.com",
        expected_account_uri=ACCOUNT_URI,
        resolver=signed_resolver,
    )
    assert signed.allowed is True
    assert signed.dnssec_active is True
    assert len(signed.guidance) == 1
    assert f"accounturi={ACCOUNT_URI}" in signed.guidance[0]
    assert "validationmethods=dns-01" in signed.guidance[0]


async def test_issue_allow_deny_and_empty_semicolon() -> None:
    _, allow_resolver = _make_resolver(
        {"example.com": CaaQueryResponse(records=((0, "issue", "LETSENCRYPT.ORG."),))}
    )
    allowed = await check_caa_preflight("app.example.com", resolver=allow_resolver)
    assert allowed.allowed is True
    assert allowed.matched_domain == "example.com"
    assert allowed.effective_tag == "issue"

    _, deny_resolver = _make_resolver(
        {"example.com": CaaQueryResponse(records=((0, "issue", "digicert.com"),))}
    )
    denied = await check_caa_preflight("app.example.com", resolver=deny_resolver)
    assert denied.allowed is False
    assert denied.matched_domain == "example.com"
    assert denied.effective_tag == "issue"
    assert denied.reason is not None

    _, empty_resolver = _make_resolver(
        {"example.com": CaaQueryResponse(records=((0, "issue", ";"),))}
    )
    forbidden = await check_caa_preflight("app.example.com", resolver=empty_resolver)
    assert forbidden.allowed is False
    assert forbidden.matched_domain == "example.com"
    assert forbidden.effective_tag == "issue"
    assert forbidden.reason is not None


async def test_wildcard_issuewild_overrides_issue_and_falls_back_when_absent() -> None:
    _, override_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=(
                    (0, "issue", "letsencrypt.org"),
                    (0, "issuewild", ";"),
                )
            )
        }
    )
    wild_denied = await check_caa_preflight("*.example.com", resolver=override_resolver)
    assert wild_denied.allowed is False
    assert wild_denied.effective_tag == "issuewild"

    non_wild_allowed = await check_caa_preflight("example.com", resolver=override_resolver)
    assert non_wild_allowed.allowed is True
    assert non_wild_allowed.effective_tag == "issue"

    _, fallback_resolver = _make_resolver(
        {"example.com": CaaQueryResponse(records=((0, "issue", "letsencrypt.org"),))}
    )
    wild_fallback = await check_caa_preflight("*.example.com", resolver=fallback_resolver)
    assert wild_fallback.allowed is True
    assert wild_fallback.effective_tag == "issue"


async def test_parent_walk_skips_iodef_only_child() -> None:
    queries, resolver = _make_resolver(
        {
            "app.example.com": CaaQueryResponse(
                records=((0, "iodef", "mailto:sec@example.com"),)
            ),
            "example.com": CaaQueryResponse(
                records=((0, "issue", "letsencrypt.org"),)
            ),
        }
    )
    result = await check_caa_preflight("app.example.com", resolver=resolver)
    assert result.allowed is True
    assert result.matched_domain == "app.example.com"
    assert result.effective_tag is None
    assert len(result.records) == 1
    assert result.guidance == ()
    assert result.reason is None
    assert queries == ["app.example.com"]


@pytest.mark.parametrize(
    ("identifier", "child_record", "parent_record"),
    [
        (
            "app.example.com",
            (0, "iodef", "mailto:sec@example.com"),
            (0, "issue", ";"),
        ),
        (
            "app.example.com",
            (0, "futuretag", "value"),
            (0, "issue", "digicert.com"),
        ),
        (
            "app.example.com",
            (0, "issuewild", "digicert.com"),
            (0, "issue", "digicert.com"),
        ),
        (
            "*.app.example.com",
            (0, "iodef", "mailto:sec@example.com"),
            (0, "issuewild", ";"),
        ),
    ],
)
async def test_tree_climb_stops_at_first_non_empty_caa_rrset(
    identifier: str,
    child_record: tuple[int, str, str],
    parent_record: tuple[int, str, str],
) -> None:
    queries, resolver = _make_resolver(
        {
            "app.example.com": CaaQueryResponse(records=(child_record,)),
            "example.com": CaaQueryResponse(records=(parent_record,)),
        }
    )
    result = await check_caa_preflight(identifier, resolver=resolver)
    assert result.allowed is True
    assert result.matched_domain == "app.example.com"
    assert result.effective_tag is None
    assert len(result.records) == 1
    assert result.guidance == ()
    assert result.reason is None
    assert queries == ["app.example.com"]


async def test_cname_follow_and_fallback_to_original_parent() -> None:
    _, hit_resolver = _make_resolver(
        {
            "app.example.com": CaaQueryResponse(records=(), cname_target="target.vendor.test"),
            "target.vendor.test": CaaQueryResponse(records=((0, "issue", "digicert.com"),)),
        }
    )
    alias_denied = await check_caa_preflight("app.example.com", resolver=hit_resolver)
    assert alias_denied.allowed is False
    assert alias_denied.matched_domain == "target.vendor.test"

    queries, fallback_resolver = _make_resolver(
        {
            "app.example.com": CaaQueryResponse(records=(), cname_target="target.vendor.test"),
            "target.vendor.test": CaaQueryResponse(records=()),
            "vendor.test": CaaQueryResponse(records=((0, "issue", "digicert.com"),)),
            "example.com": CaaQueryResponse(records=((0, "issue", "letsencrypt.org"),)),
        }
    )
    fallback_allowed = await check_caa_preflight("app.example.com", resolver=fallback_resolver)
    assert fallback_allowed.allowed is True
    assert fallback_allowed.matched_domain == "example.com"
    assert queries == ["app.example.com", "target.vendor.test", "example.com"]


async def test_cname_cycle_guard_fails_closed() -> None:
    queries, resolver = _make_resolver(
        {
            "a.example.com": CaaQueryResponse(records=(), cname_target="b.example.com"),
            "b.example.com": CaaQueryResponse(records=(), cname_target="a.example.com"),
        }
    )
    result = await check_caa_preflight("a.example.com", resolver=resolver)
    assert result.allowed is False
    assert result.reason is not None
    assert "cycle" in result.reason.lower()
    assert queries == ["a.example.com", "b.example.com"]


async def test_unknown_critical_flag_denies_issuance() -> None:
    _, critical_resolver = _make_resolver(
        {"example.com": CaaQueryResponse(records=((128, "futuretag", "value"),))}
    )
    denied = await check_caa_preflight("app.example.com", resolver=critical_resolver)
    assert denied.allowed is False
    assert denied.matched_domain == "example.com"
    assert denied.effective_tag is None
    assert denied.reason is not None

    _, non_critical_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=(
                    (0, "futuretag", "value"),
                    (0, "issue", "letsencrypt.org"),
                )
            )
        }
    )
    allowed = await check_caa_preflight("app.example.com", resolver=non_critical_resolver)
    assert allowed.allowed is True


async def test_rfc8657_validationmethods_allow_and_deny() -> None:
    _, allow_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", "letsencrypt.org; validationmethods=http-01,dns-01"),)
            )
        }
    )
    allowed = await check_caa_preflight("app.example.com", resolver=allow_resolver)
    assert allowed.allowed is True

    _, deny_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", "letsencrypt.org; validationmethods=http-01"),)
            )
        }
    )
    denied = await check_caa_preflight("app.example.com", resolver=deny_resolver)
    assert denied.allowed is False
    assert denied.reason is not None


async def test_rfc8657_accounturi_match_mismatch_and_missing_expected() -> None:
    _, resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", f"letsencrypt.org; accounturi={ACCOUNT_URI}"),)
            )
        }
    )

    matched = await check_caa_preflight(
        "app.example.com",
        expected_account_uri=ACCOUNT_URI,
        resolver=resolver,
    )
    assert matched.allowed is True

    mismatched = await check_caa_preflight(
        "app.example.com",
        expected_account_uri="https://acme-v02.api.letsencrypt.org/acme/acct/999",
        resolver=resolver,
    )
    assert mismatched.allowed is False
    assert mismatched.reason is not None

    missing_expected = await check_caa_preflight("app.example.com", resolver=resolver)
    assert missing_expected.allowed is False
    assert missing_expected.reason is not None
    assert "accounturi" in missing_expected.reason.lower()


async def test_dnssec_guidance_emitted_only_when_ad_true_and_params_missing() -> None:
    _, unsigned_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", "letsencrypt.org"),),
                dnssec_authenticated=False,
            )
        }
    )
    unsigned = await check_caa_preflight(
        "example.com",
        expected_account_uri=ACCOUNT_URI,
        resolver=unsigned_resolver,
    )
    assert unsigned.allowed is True
    assert unsigned.dnssec_active is False
    assert unsigned.guidance == ()

    _, signed_missing_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", "letsencrypt.org"),),
                dnssec_authenticated=True,
            )
        }
    )
    signed_missing = await check_caa_preflight(
        "example.com",
        expected_account_uri=ACCOUNT_URI,
        resolver=signed_missing_resolver,
    )
    assert signed_missing.allowed is True
    assert signed_missing.dnssec_active is True
    assert any("accounturi=" in item for item in signed_missing.guidance)
    assert any("validationmethods=dns-01" in item for item in signed_missing.guidance)

    _, signed_complete_resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=(
                    (
                        0,
                        "issue",
                        f"letsencrypt.org; accounturi={ACCOUNT_URI}; validationmethods=dns-01",
                    ),
                ),
                dnssec_authenticated=True,
            )
        }
    )
    signed_complete = await check_caa_preflight(
        "example.com",
        expected_account_uri=ACCOUNT_URI,
        resolver=signed_complete_resolver,
    )
    assert signed_complete.allowed is True
    assert signed_complete.dnssec_active is True
    assert signed_complete.guidance == ()


async def test_invalid_identifier_raises_caa_lookup_error() -> None:
    _, resolver = _make_resolver({})
    with pytest.raises(CaaLookupError):
        await check_caa_preflight("  ", resolver=resolver)
    with pytest.raises(CaaLookupError):
        await check_caa_preflight("*.", resolver=resolver)


@pytest.mark.parametrize(
    ("identifier", "ca_domain"),
    [
        ("-example.com", "letsencrypt.org"),
        ("example-.com", "letsencrypt.org"),
        ("a*b.example.com", "letsencrypt.org"),
        ("sub.*.example.com", "letsencrypt.org"),
        ("*.*.example.com", "letsencrypt.org"),
        ("evil;id.example.com", "letsencrypt.org"),
        ("evil`id`.example.com", "letsencrypt.org"),
        ("evil$x.example.com", "letsencrypt.org"),
        ("evil|id.example.com", "letsencrypt.org"),
        ("evil!x.example.com", "letsencrypt.org"),
        ("a_b.example.com", "letsencrypt.org"),
        ("example.com", "-ca.example"),
        ("example.com", "ca-.example"),
        ("example.com", "*.letsencrypt.org"),
        ("example.com", "letsencrypt.org;id"),
        ("example.com", "ca`id`.org"),
        ("example.com", "ca$x.org"),
        ("example.com", "ca|id.org"),
        ("example.com", "ca!x.org"),
        ("999.999.999.999", "letsencrypt.org"),
        ("example.com", "999.999.999.999"),
        ("256.0.0.1", "letsencrypt.org"),
        ("01.02.03.04", "letsencrypt.org"),
        ("1.2.3", "letsencrypt.org"),
        ("12345", "letsencrypt.org"),
    ],
)
async def test_invalid_dns_and_ca_labels_rejected(
    identifier: str,
    ca_domain: str,
) -> None:
    _, resolver = _make_resolver({})
    with pytest.raises(CaaInvalidInputError):
        await check_caa_preflight(identifier, ca_domain=ca_domain, resolver=resolver)


async def test_blank_expected_account_uri_matches_none() -> None:
    _, resolver = _make_resolver(
        {
            "example.com": CaaQueryResponse(
                records=((0, "issue", f"letsencrypt.org; accounturi={ACCOUNT_URI}"),)
            )
        }
    )
    none_res = await check_caa_preflight(
        "example.com",
        expected_account_uri=None,
        resolver=resolver,
    )
    for blank in ("", "   "):
        blank_res = await check_caa_preflight(
            "example.com",
            expected_account_uri=blank,
            resolver=resolver,
        )
        assert blank_res.allowed is False
        assert blank_res.reason == none_res.reason
