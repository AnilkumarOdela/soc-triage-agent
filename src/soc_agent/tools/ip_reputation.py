"""
soc_agent.tools.ip_reputation
=============================
IP reputation enrichment using AbuseIPDB when ``ABUSEIPDB_API_KEY`` is present,
falling back to a local static IP/CIDR blocklist file otherwise.

Results are cached on disk, and network/timeout errors degrade gracefully to
``status="unavailable"`` without raising.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, Field

from soc_agent.config import get_settings


class IPReputationResult(BaseModel):
    """Typed output of ``check_ip_reputation``."""

    status: Literal["ok", "no_signal", "unavailable"]
    ip: str
    source: Literal["abuseipdb", "static_blocklist", "none"]
    is_malicious: bool | None = None
    abuse_confidence_score: int | None = Field(default=None, ge=0, le=100)
    total_reports: int | None = Field(default=None, ge=0)
    country_code: str | None = None
    usage_type: str | None = None
    isp: str | None = None
    cached: bool = False
    error: str | None = None


# Actual internal/non-routable networks (RFC 1918, loopback, link-local, CGNAT,
# ULA, unspecified). RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) are intentionally excluded so offline fixtures/blocklist demos work.
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)


def _is_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_multicast:
        return True
    return any(
        ip_obj.version == net.version and ip_obj in net for net in _PRIVATE_NETWORKS
    )


def _cache_file(cache_dir: Path, mode: str, ip_norm: str) -> Path:
    digest = hashlib.sha256(f"{mode}:{ip_norm}".encode("utf-8")).hexdigest()[:24]
    return cache_dir / f"{mode}_{digest}.json"


def _read_cache(cache_dir: Path | None, mode: str, ip_norm: str) -> IPReputationResult | None:
    if cache_dir is None:
        return None
    path = _cache_file(cache_dir, mode, ip_norm)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        result = IPReputationResult.model_validate(data)
        return result.model_copy(update={"cached": True})
    except Exception:
        return None


def _write_cache(cache_dir: Path | None, mode: str, ip_norm: str, result: IPReputationResult) -> None:
    if cache_dir is None or result.status != "ok":
        return
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = _cache_file(cache_dir, mode, ip_norm)
    payload = result.model_copy(update={"cached": False}).model_dump(mode="json")
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


def _check_static_blocklist(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    blocklist_path: Path,
) -> IPReputationResult:
    ip_str = str(ip_obj)
    if not blocklist_path.exists():
        return IPReputationResult(
            status="unavailable",
            ip=ip_str,
            source="static_blocklist",
            error=f"blocklist file not found: {blocklist_path}",
        )

    try:
        lines = blocklist_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return IPReputationResult(
            status="unavailable",
            ip=ip_str,
            source="static_blocklist",
            error=f"failed to read blocklist: {exc}",
        )

    for raw_line in lines:
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip_obj.version == network.version and ip_obj in network:
            return IPReputationResult(
                status="ok",
                ip=ip_str,
                source="static_blocklist",
                is_malicious=True,
                abuse_confidence_score=100,
                total_reports=1,
            )

    return IPReputationResult(
        status="no_signal",
        ip=ip_str,
        source="static_blocklist",
        is_malicious=None,
        abuse_confidence_score=None,
        total_reports=None,
        error="no AbuseIPDB API key and IP absent from local static blocklist",
    )


def _check_abuseipdb(
    ip_str: str,
    api_key: str,
    *,
    timeout_seconds: float,
    http_client: httpx.Client | None,
) -> IPReputationResult:
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip_str, "maxAgeInDays": "90"}

    try:
        if http_client is not None:
            resp = http_client.get(url, headers=headers, params=params, timeout=timeout_seconds)
        else:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.get(url, headers=headers, params=params)
        resp.raise_for_status()
        body = resp.json()
        data = body.get("data")
        if not isinstance(data, dict):
            return IPReputationResult(
                status="unavailable",
                ip=ip_str,
                source="abuseipdb",
                error="unexpected AbuseIPDB response shape",
            )
        score = int(data.get("abuseConfidenceScore", 0))
        score = max(0, min(100, score))
        reports = int(data.get("totalReports", 0))
        return IPReputationResult(
            status="ok",
            ip=ip_str,
            source="abuseipdb",
            is_malicious=score >= 50,
            abuse_confidence_score=score,
            total_reports=max(0, reports),
            country_code=data.get("countryCode"),
            usage_type=data.get("usageType"),
            isp=data.get("isp"),
        )
    except httpx.TimeoutException:
        return IPReputationResult(
            status="unavailable",
            ip=ip_str,
            source="abuseipdb",
            error="AbuseIPDB request timed out",
        )
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        return IPReputationResult(
            status="unavailable",
            ip=ip_str,
            source="abuseipdb",
            error=f"AbuseIPDB lookup failed: {exc}",
        )


def check_ip_reputation(
    ip: str,
    *,
    api_key: str | None = None,
    blocklist_path: Path | str | None = None,
    cache_dir: Path | str | None = None,
    use_cache: bool = True,
    timeout_seconds: float = 5.0,
    http_client: httpx.Client | None = None,
) -> IPReputationResult:
    """
    Check reputation for ``ip`` using AbuseIPDB if an API key is configured,
    or the local static blocklist file otherwise. Never raises on network/timeout errors.
    """
    settings = get_settings()
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
    except ValueError:
        return IPReputationResult(
            status="unavailable",
            ip=ip.strip()[:64],
            source="none",
            error="invalid IP address",
        )

    ip_norm = str(ip_obj)
    if _is_private_ip(ip_obj):
        return IPReputationResult(
            status="no_signal",
            ip=ip_norm,
            source="none",
            is_malicious=None,
            error="private or non-routable IP address",
        )

    resolved_key = api_key if api_key is not None else settings.abuseipdb_api_key
    resolved_key = resolved_key.strip() if resolved_key else None
    mode = "abuseipdb" if resolved_key else "static_blocklist"

    resolved_cache: Path | None = None
    if use_cache:
        resolved_cache = (
            Path(cache_dir)
            if cache_dir is not None
            else settings.llm_cache_dir / "ip_reputation"
        )
        cached = _read_cache(resolved_cache, mode, ip_norm)
        if cached is not None:
            return cached

    if resolved_key:
        result = _check_abuseipdb(
            ip_norm,
            resolved_key,
            timeout_seconds=timeout_seconds,
            http_client=http_client,
        )
    else:
        resolved_blocklist = (
            Path(blocklist_path) if blocklist_path is not None else settings.ip_blocklist_path
        )
        result = _check_static_blocklist(ip_obj, resolved_blocklist)

    if result.status == "ok":
        _write_cache(resolved_cache, mode, ip_norm, result)
    return result
