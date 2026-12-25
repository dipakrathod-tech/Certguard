from __future__ import annotations

import math
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

_KNOWN_TAGS = frozenset({"issue", "issuewild", "iodef"})
_CRITICAL_FLAG = 0x80
_MAX_CNAME_HOPS = 8
_DNS_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class CaaLookupError(Exception):
    """Raised when a CAA DNS lookup fails or inputs are invalid."""


class CaaInvalidInputError(CaaLookupError):
    """Raised when a caller-supplied CAA identifier is invalid."""


@dataclass(frozen=True, slots=True)
class CaaRecord:
    """Parsed CAA resource record associated with an owner DNS name."""

    flags: int
    tag: str
    value: str
    owner_name: str
    parameters: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class CaaQueryResponse:
    """Single DNS node response for a CAA query."""

    records: tuple[tuple[int, str, str], ...]
    cname_target: str | None = None
    dnssec_authenticated: bool = False


@dataclass(frozen=True, slots=True)
class CaaPreflightResult:
    """Result of evaluating RFC 8659 / RFC 8657 CAA preflight rules."""

    identifier: str
    allowed: bool
    dnssec_active: bool
    matched_domain: str | None
    effective_tag: Literal["issue", "issuewild"] | None
    records: tuple[CaaRecord, ...]
    guidance: tuple[str, ...] = ()
    reason: str | None = None


def parse_caa_value(raw_value: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Parse issuer domain and RFC 8657 semicolon-separated key=value parameters."""
    parts = raw_value.split(";")
    issuer = parts[0].strip().rstrip(".").lower()
    params: list[tuple[str, str]] = []
    for raw_param in parts[1:]:
        part = raw_param.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            params.append((key.strip().lower(), val.strip()))
        else:
            params.append((part.lower(), ""))
    return issuer, tuple(params)


def _validate_dns_labels(domain: str, *, field_name: str) -> None:
    if (
        not domain
        or len(domain) > 253
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 or ch in "/\\:?#@," for ch in domain)
    ):
        raise CaaInvalidInputError(f"{field_name} must be a non-empty DNS name")
    labels = domain.split(".")
    if any(not label or len(label) > 63 or not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise CaaInvalidInputError(f"{field_name} contains an invalid DNS label")
    try:
        dns.name.from_text(domain)
    except dns.exception.DNSException as exc:
        raise CaaInvalidInputError(f"{field_name} is not a valid DNS name: {exc}") from exc


def _normalize_identifier(identifier: str) -> tuple[str, str, bool]:
    if not isinstance(identifier, str):
        raise CaaInvalidInputError("identifier must be a string")
    norm = identifier.strip().rstrip(".").lower()
    if not norm or any(ch.isspace() for ch in norm):
        raise CaaInvalidInputError("identifier must be a non-empty DNS name")
    if norm == "*":
        raise CaaInvalidInputError("wildcard identifier must include a base domain")
    if norm.startswith("*."):
        walk_name = norm[2:]
        if not walk_name or any(ch.isspace() for ch in walk_name):
            raise CaaInvalidInputError("wildcard identifier must include a base domain")
        _validate_dns_labels(walk_name, field_name="identifier")
        return norm, walk_name, True
    _validate_dns_labels(norm, field_name="identifier")
    return norm, norm, False


def _validate_nameservers(nameservers: Sequence[str] | None) -> tuple[str, ...]:
    if nameservers is None:
        try:
            configured = dns.asyncresolver.Resolver().nameservers
        except dns.exception.DNSException as exc:
            raise CaaLookupError(f"failed to load system nameservers: {exc}") from exc
        ns_list = tuple(str(ns) for ns in configured)
    else:
        if isinstance(nameservers, (str, bytes)):
            raise CaaLookupError("nameservers must be a sequence of server addresses")
        ns_list = tuple(ns.strip() for ns in nameservers if isinstance(ns, str) and ns.strip())
    if not ns_list:
        raise CaaLookupError("no nameservers available for CAA lookup")
    return ns_list


async def _default_caa_query(
    domain: str,
    *,
    nameservers: tuple[str, ...],
    timeout: float,
) -> CaaQueryResponse:
    try:
        qname = dns.name.from_text(domain)
    except dns.exception.DNSException as exc:
        raise CaaInvalidInputError(f"invalid DNS name {domain!r}: {exc}") from exc
    query = dns.message.make_query(
        qname,
        dns.rdatatype.CAA,
        use_edns=0,
        want_dnssec=True,
        flags=dns.flags.RD | dns.flags.AD,
    )
    last_error: str | None = None
    for ns in nameservers:
        try:
            response, _ = await dns.asyncquery.udp_with_fallback(query, ns, timeout=timeout)
        except (dns.exception.DNSException, OSError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            continue

        rcode = response.rcode()
        authenticated = bool(response.flags & dns.flags.AD)
        if rcode == dns.rcode.NXDOMAIN:
            return CaaQueryResponse(
                records=(),
                cname_target=None,
                dnssec_authenticated=authenticated,
            )
        if rcode != dns.rcode.NOERROR:
            last_error = f"DNS rcode {dns.rcode.to_text(rcode)} from {ns}"
            continue

        records: list[tuple[int, str, str]] = []
        cname_target: str | None = None
        for rrset in response.answer:
            if rrset.name != qname:
                continue
            if rrset.rdtype == dns.rdatatype.CAA:
                for rdata in rrset:
                    tag = rdata.tag.decode("ascii", errors="replace")
                    value = rdata.value.decode("utf-8", errors="replace")
                    records.append((int(rdata.flags), tag, value))
            elif rrset.rdtype == dns.rdatatype.CNAME and cname_target is None:
                for rdata in rrset:
                    cname_target = str(rdata.target).rstrip(".").lower()
                    break

        return CaaQueryResponse(
            records=tuple(records),
            cname_target=cname_target,
            dnssec_authenticated=authenticated,
        )

    raise CaaLookupError(f"CAA lookup failed for {domain!r}: {last_error or 'unknown error'}")


def _build_missing_guidance(
    *,
    tag: Literal["issue", "issuewild"],
    ca_domain: str,
    challenge_method: str,
    expected_account_uri: str | None,
    need_accounturi: bool,
    need_validationmethods: bool,
) -> tuple[str, ...]:
    acct_hint = expected_account_uri if expected_account_uri else "<account-uri>"
    items: list[str] = []
    if need_accounturi:
        items.append(
            f'DNSSEC is active: add RFC 8657 accounturi={acct_hint} to your CAA {tag} record for {ca_domain}'
        )
    if need_validationmethods:
        items.append(
            f'DNSSEC is active: add RFC 8657 validationmethods={challenge_method} to your CAA {tag} record for {ca_domain}'
        )
    return tuple(items)


def _evaluate_effective_records(
    *,
    identifier: str,
    matched_domain: str,
    effective_tag: Literal["issue", "issuewild"],
    effective_records: Sequence[CaaRecord],
    all_node_records: tuple[CaaRecord, ...],
    ca_domain: str,
    challenge_method: str,
    expected_account_uri: str | None,
    dnssec_active: bool,
) -> CaaPreflightResult:
    permitting: list[tuple[bool, bool]] = []
    acct_missing_expected = False
    acct_mismatch = False
    method_mismatch = False
    saw_issuer_match = False
    all_empty_issuer = True

    for rec in effective_records:
        issuer, params = parse_caa_value(rec.value)
        if issuer:
            all_empty_issuer = False
        if issuer != ca_domain:
            continue

        saw_issuer_match = True
        method_values = [val for key, val in params if key == "validationmethods"]
        acct_values = [val for key, val in params if key == "accounturi"]

        has_method = bool(method_values)
        if has_method:
            allowed_methods = {
                entry.strip().lower()
                for raw_list in method_values
                for entry in raw_list.split(",")
                if entry.strip()
            }
            if challenge_method not in allowed_methods:
                method_mismatch = True
                continue

        has_acct = bool(acct_values)
        if has_acct:
            if expected_account_uri is None:
                acct_missing_expected = True
                continue
            if len(acct_values) != 1 or acct_values[0] != expected_account_uri:
                acct_mismatch = True
                continue

        permitting.append((has_acct, has_method))

    if permitting:
        guidance: tuple[str, ...] = ()
        if dnssec_active:
            need_acct = not any(has_acct for has_acct, _ in permitting)
            need_method = not any(has_method for _, has_method in permitting)
            guidance = _build_missing_guidance(
                tag=effective_tag,
                ca_domain=ca_domain,
                challenge_method=challenge_method,
                expected_account_uri=expected_account_uri,
                need_accounturi=need_acct,
                need_validationmethods=need_method,
            )
        return CaaPreflightResult(
            identifier=identifier,
            allowed=True,
            dnssec_active=dnssec_active,
            matched_domain=matched_domain,
            effective_tag=effective_tag,
            records=all_node_records,
            guidance=guidance,
            reason=None,
        )

    if saw_issuer_match:
        if acct_missing_expected:
            reason = (
                f"CAA {effective_tag} record at {matched_domain} sets accounturi, "
                "which cannot be verified without expected_account_uri"
            )
        elif acct_mismatch:
            reason = (
                f"CAA {effective_tag} record at {matched_domain} restricts accounturi "
                "and does not match expected_account_uri"
            )
        elif method_mismatch:
            reason = (
                f"CAA {effective_tag} record at {matched_domain} restricts validationmethods "
                f"and does not allow {challenge_method}"
            )
        else:
            reason = f"CAA {effective_tag} records at {matched_domain} do not authorize {ca_domain}"
    elif all_empty_issuer:
        reason = f"CAA {effective_tag} record at {matched_domain} forbids all issuance"
    else:
        reason = f"CAA {effective_tag} records at {matched_domain} do not authorize {ca_domain}"

    return CaaPreflightResult(
        identifier=identifier,
        allowed=False,
        dnssec_active=dnssec_active,
        matched_domain=matched_domain,
        effective_tag=effective_tag,
        records=all_node_records,
        guidance=(),
        reason=reason,
    )


async def check_caa_preflight(
    identifier: str,
    *,
    ca_domain: str = "letsencrypt.org",
    challenge_method: str = "dns-01",
    expected_account_uri: str | None = None,
    resolver: Callable[[str], Awaitable[CaaQueryResponse]] | None = None,
    nameservers: Sequence[str] | None = None,
    timeout: float = 10.0,
) -> CaaPreflightResult:
    """Evaluate RFC 8659 / RFC 8657 CAA authorization for an identifier."""
    norm_id, walk_name, is_wildcard = _normalize_identifier(identifier)
    norm_ca = ca_domain.strip().rstrip(".").lower()
    if not norm_ca:
        raise CaaInvalidInputError("ca_domain must be a non-empty domain name")
    _validate_dns_labels(norm_ca, field_name="ca_domain")
    norm_method = challenge_method.strip().lower()
    if not norm_method:
        raise CaaInvalidInputError("challenge_method must be non-empty")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise CaaLookupError("timeout must be a positive finite number")
    norm_expected_acct = (
        expected_account_uri.strip() if expected_account_uri is not None else None
    )

    if resolver is not None:
        query_fn = resolver
    else:
        ns_list = _validate_nameservers(nameservers)
        timeout_float = float(timeout)

        async def query_fn(domain: str) -> CaaQueryResponse:
            return await _default_caa_query(
                domain,
                nameservers=ns_list,
                timeout=timeout_float,
            )

    labels = walk_name.split(".")
    candidates = [".".join(labels[i:]) for i in range(len(labels))]
    dnssec_active = False

    for node_domain in candidates:
        current = node_domain
        seen_targets = {current}
        hops = 0

        while True:
            resp = await query_fn(current)
            dnssec_active = dnssec_active or resp.dnssec_authenticated

            node_records: list[CaaRecord] = []
            for flags, raw_tag, raw_value in resp.records:
                tag = raw_tag.strip().lower()
                params = (
                    parse_caa_value(raw_value)[1]
                    if tag in ("issue", "issuewild")
                    else ()
                )
                node_records.append(
                    CaaRecord(
                        flags=flags,
                        tag=tag,
                        value=raw_value,
                        owner_name=current,
                        parameters=params,
                    )
                )

            all_node_records = tuple(node_records)
            for rec in all_node_records:
                if (rec.flags & _CRITICAL_FLAG) and rec.tag not in _KNOWN_TAGS:
                    return CaaPreflightResult(
                        identifier=norm_id,
                        allowed=False,
                        dnssec_active=dnssec_active,
                        matched_domain=current,
                        effective_tag=None,
                        records=all_node_records,
                        guidance=(),
                        reason=f"unknown critical CAA tag {rec.tag!r} at {current}",
                    )

            issue_records = [rec for rec in all_node_records if rec.tag == "issue"]
            issuewild_records = [rec for rec in all_node_records if rec.tag == "issuewild"]

            if is_wildcard and issuewild_records:
                return _evaluate_effective_records(
                    identifier=norm_id,
                    matched_domain=current,
                    effective_tag="issuewild",
                    effective_records=issuewild_records,
                    all_node_records=all_node_records,
                    ca_domain=norm_ca,
                    challenge_method=norm_method,
                    expected_account_uri=norm_expected_acct,
                    dnssec_active=dnssec_active,
                )
            if issue_records:
                return _evaluate_effective_records(
                    identifier=norm_id,
                    matched_domain=current,
                    effective_tag="issue",
                    effective_records=issue_records,
                    all_node_records=all_node_records,
                    ca_domain=norm_ca,
                    challenge_method=norm_method,
                    expected_account_uri=norm_expected_acct,
                    dnssec_active=dnssec_active,
                )
            if all_node_records:
                return CaaPreflightResult(
                    identifier=norm_id,
                    allowed=True,
                    dnssec_active=dnssec_active,
                    matched_domain=current,
                    effective_tag=None,
                    records=all_node_records,
                    guidance=(),
                    reason=None,
                )

            if resp.cname_target is not None:
                target = resp.cname_target.strip().rstrip(".").lower()
                if not target:
                    break
                if target in seen_targets:
                    return CaaPreflightResult(
                        identifier=norm_id,
                        allowed=False,
                        dnssec_active=dnssec_active,
                        matched_domain=current,
                        effective_tag=None,
                        records=(),
                        guidance=(),
                        reason=f"CNAME cycle detected while resolving CAA: {current} -> {target}",
                    )
                if hops >= _MAX_CNAME_HOPS:
                    return CaaPreflightResult(
                        identifier=norm_id,
                        allowed=False,
                        dnssec_active=dnssec_active,
                        matched_domain=current,
                        effective_tag=None,
                        records=(),
                        guidance=(),
                        reason=(
                            f"CNAME chain exceeded maximum depth of {_MAX_CNAME_HOPS} hops "
                            f"at {current}"
                        ),
                    )
                seen_targets.add(target)
                current = target
                hops += 1
                continue

            break

    guidance: tuple[str, ...] = ()
    if dnssec_active:
        rec_tag: Literal["issue", "issuewild"] = "issuewild" if is_wildcard else "issue"
        acct_hint = norm_expected_acct if norm_expected_acct else "<account-uri>"
        guidance = (
            (
                f'DNSSEC is active with no CAA record: add RFC 8657 0 {rec_tag} '
                f'"{norm_ca}; accounturi={acct_hint}; validationmethods={norm_method}"'
            ),
        )
    return CaaPreflightResult(
        identifier=norm_id,
        allowed=True,
        dnssec_active=dnssec_active,
        matched_domain=None,
        effective_tag=None,
        records=(),
        guidance=guidance,
        reason=None,
    )
