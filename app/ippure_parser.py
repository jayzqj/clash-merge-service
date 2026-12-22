"""Pure whitelist dual-track parser for IPPure /v1/info JSON responses.

Splits a single response into:
- Track A: PurityScorePayload (fraudScore 0-100)
- Track B: ExitAttributePayload (ip, ip_family, is_residential, is_broadcast,
  asn, as_organization, country_code)

Strict Stage 1 contract:
- Never raises on missing fraudScore so valid exit attributes are still saved.
- Never coerces missing booleans to False (missing stays None / SQL NULL).
- Never adds unreturned fields (no mobile/business/hosting/native/dual_isp).
- Rejects IP mismatch or IPv6/IPv4 family mismatch without polluting caches.
"""
from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass

from app.names import valid_country_code

SOURCE_IPPURE = "ippure"
SCHEMA_VERSION_IPPURE = "ippure-v1"


def normalize_exact_ip(value: object) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or "%" in value:
        return None, None
    text = value.strip()
    if not text:
        return None, None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None, None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    family = "ipv6" if addr.version == 6 else "ipv4"
    return str(addr), family


@dataclass(frozen=True)
class PurityScorePayload:
    score_valid: bool
    score: int | None
    method: str = "fraud-v1"


@dataclass(frozen=True)
class ExitAttributePayload:
    ip: str | None
    ip_family: str | None
    source: str
    schema_version: str
    is_residential: bool | None
    is_broadcast: bool | None
    asn: int | None
    as_organization: str | None
    country_code: str | None
    status: str  # 'valid' | 'partial' | 'ip_mismatch' | 'failed'
    error_reason: str | None = None


@dataclass(frozen=True)
class IppureDualResult:
    status: str  # 'ok' | 'ip_mismatch' | 'failed'
    observed_ip: str | None
    ip_family: str | None
    purity: PurityScorePayload
    attributes: ExitAttributePayload
    error_reason: str | None = None


def parse_asn(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if type(value) is int:
        return value if 0 < value <= 0xFFFFFFFF else None
    if isinstance(value, str):
        text = value.strip()
        if text.upper().startswith("AS"):
            text = text[2:].strip()
        if len(text) <= 10 and text.isascii() and text.isdigit():
            num = int(text)
            return num if 0 < num <= 0xFFFFFFFF else None
    return None


def parse_org(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned[:128] if cleaned else None


def _parse_bool(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _failed_result(status: str, reason: str, observed_ip: str | None = None,
                   ip_family: str | None = None) -> IppureDualResult:
    return IppureDualResult(
        status=status,
        observed_ip=observed_ip,
        ip_family=ip_family,
        purity=PurityScorePayload(score_valid=False, score=None),
        attributes=ExitAttributePayload(
            ip=observed_ip,
            ip_family=ip_family,
            source=SOURCE_IPPURE,
            schema_version=SCHEMA_VERSION_IPPURE,
            is_residential=None,
            is_broadcast=None,
            asn=None,
            as_organization=None,
            country_code=None,
            status=status,
            error_reason=reason[:128],
        ),
        error_reason=reason[:128],
    )


def parse_ippure_dual(
    data: object,
    *,
    expected_ip: str | None = None,
    verified_ipv6: bool = False,
) -> IppureDualResult:
    if not isinstance(data, dict):
        return _failed_result("failed", "响应不是 JSON 对象")

    observed_ip, ip_family = normalize_exact_ip(data.get("ip"))
    if not observed_ip or not ip_family:
        return _failed_result("failed", "响应缺少有效 IP")

    if verified_ipv6 and ip_family != "ipv6":
        return _failed_result("ip_mismatch", "预期 IPv6 出口但返回非 IPv6", observed_ip, ip_family)

    if expected_ip:
        exp_ip, exp_family = normalize_exact_ip(expected_ip)
        if exp_ip and (observed_ip != exp_ip or ip_family != exp_family):
            return _failed_result("ip_mismatch", "响应 IP 与实测出口不一致", observed_ip, ip_family)

    # Track A: fraudScore (missing or invalid does NOT abort Track B)
    raw_score = data.get("fraudScore")
    if (
        type(raw_score) in (int, float)
        and not isinstance(raw_score, bool)
        and math.isfinite(raw_score)
        and 0 <= raw_score <= 100
    ):
        purity = PurityScorePayload(score_valid=True, score=int(raw_score))
    else:
        purity = PurityScorePayload(score_valid=False, score=None)

    # Track B: strict IPPure field whitelist; missing booleans remain None
    is_residential = _parse_bool(data.get("isResidential"))
    is_broadcast = _parse_bool(data.get("isBroadcast"))
    asn = parse_asn(data.get("asn"))
    as_organization = parse_org(data.get("asOrganization"))
    country_code = valid_country_code(data.get("countryCode"))

    attr_status = "valid" if (is_residential is not None and is_broadcast is not None) else "partial"
    attributes = ExitAttributePayload(
        ip=observed_ip,
        ip_family=ip_family,
        source=SOURCE_IPPURE,
        schema_version=SCHEMA_VERSION_IPPURE,
        is_residential=is_residential,
        is_broadcast=is_broadcast,
        asn=asn,
        as_organization=as_organization,
        country_code=country_code,
        status=attr_status,
        error_reason=None,
    )
    return IppureDualResult(
        status="ok",
        observed_ip=observed_ip,
        ip_family=ip_family,
        purity=purity,
        attributes=attributes,
        error_reason=None,
    )
