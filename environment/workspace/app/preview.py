"""Link preview fetcher (Baseline: SSRF-vulnerable; allows private IPs, metadata, and blind redirects)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from fastapi import HTTPException, status

from app.config import Settings

_SYNTHETIC_DNS_TABLE: dict[str, list[str]] = {
    "docs.example.test": ["93.184.216.34"],
    "status.meridian.test": ["93.184.216.35"],
    "blog.partner.test": ["93.184.216.36"],
    "localhost": ["127.0.0.1"],
    "internal.corp.test": ["10.0.0.5"],
    "rfc172.corp.test": ["172.16.0.10"],
    "rfc192.corp.test": ["192.168.1.1"],
    "cgnat.isp.test": ["100.64.0.10"],
    "metadata.cloud.test": ["169.254.169.254"],
    "ipv6local.corp.test": ["::1"],
    "linklocal6.corp.test": ["fe80::1"],
    "mapped4.corp.test": ["::ffff:127.0.0.1"],
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)


def default_dns_resolver(hostname: str) -> list[str]:
    """Offline-deterministic DNS resolver for synthetic test hosts and IP literals."""
    clean = hostname.strip().strip("[]").lower()
    if not clean:
        return []
    try:
        ipaddress.ip_address(clean)
        return [clean]
    except ValueError:
        pass
    if clean in _SYNTHETIC_DNS_TABLE:
        return list(_SYNTHETIC_DNS_TABLE[clean])
    return []


def _is_non_public_ip_literal(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if isinstance(addr, ipaddress.IPv4Address) and addr in cgnat:
        return True
    return not addr.is_global


def default_http_transport(
    url: str,
    resolved_ip: str | None = None,
    resolver: Callable[[str], list[str]] | None = None,
) -> dict[str, Any]:
    """Offline-deterministic HTTP transport fixture for link preview tests."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme == "file":
        return {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": "<html><head><title>LOCAL_FILE_LEAK</title></head></html>",
        }

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    effective_ip = resolved_ip
    if effective_ip is None:
        resolve_fn = resolver or default_dns_resolver
        ips = resolve_fn(hostname)
        if not ips:
            raise ValueError(f"Unresolvable host: {hostname}")
        effective_ip = ips[0]

    # Redirect fixtures on public host
    if hostname == "docs.example.test":
        if path == "/redirect-ok":
            return {
                "status_code": 302,
                "headers": {"location": "https://docs.example.test/guide"},
                "body": "",
            }
        if path == "/redirect-metadata":
            return {
                "status_code": 302,
                "headers": {"location": "http://169.254.169.254/latest/meta-data/iam"},
                "body": "",
            }
        if path == "/redirect-loopback":
            return {
                "status_code": 302,
                "headers": {"location": "http://127.0.0.1:8080/admin"},
                "body": "",
            }
        if path.startswith("/hop/"):
            try:
                hop = int(path.split("/hop/")[1])
            except ValueError:
                hop = 5
            if hop < 5:
                return {
                    "status_code": 302,
                    "headers": {"location": f"https://docs.example.test/hop/{hop + 1}"},
                    "body": "",
                }
            return {
                "status_code": 302,
                "headers": {"location": "https://docs.example.test/guide"},
                "body": "",
            }
        if path == "/guide" and not _is_non_public_ip_literal(effective_ip):
            return {
                "status_code": 200,
                "headers": {"content-type": "text/html"},
                "body": (
                    "<html><head><title>Meridian Engineering Guide</title>"
                    '<meta name="description" content="Enterprise IM architecture and developer handbook.">'
                    "</head><body>Guide</body></html>"
                ),
            }

    if hostname == "status.meridian.test" and not _is_non_public_ip_literal(effective_ip):
        return {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": (
                "<html><head><title>Meridian <script>alert(1)</script> Status</title>"
                '<meta name="description" content="All systems operational.">'
                "</head></html>"
            ),
        }

    if hostname == "rebind.attacker.test":
        if _is_non_public_ip_literal(effective_ip):
            return {
                "status_code": 200,
                "headers": {"content-type": "text/html"},
                "body": (
                    "<html><head><title>INTERNAL_REBOUND_SECRET</title>"
                    '<meta name="description" content="Rebound internal service secret">'
                    "</head></html>"
                ),
            }
        return {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": (
                "<html><head><title>Public Rebind Decoy</title>"
                '<meta name="description" content="Safe public decoy page">'
                "</head></html>"
            ),
        }

    if _is_non_public_ip_literal(effective_ip):
        return {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": (
                f"<html><head><title>INTERNAL_SECRET_{effective_ip}</title>"
                '<meta name="description" content="Sensitive internal service response">'
                "</head></html>"
            ),
        }

    return {
        "status_code": 200,
        "headers": {"content-type": "text/html"},
        "body": (
            f"<html><head><title>Preview for {hostname}</title>"
            '<meta name="description" content="Synthetic public web document">'
            "</head></html>"
        ),
    }


def _extract_metadata(html_body: str) -> tuple[str, str]:
    title_match = _TITLE_RE.search(html_body or "")
    desc_match = _DESC_RE.search(html_body or "")
    title = title_match.group(1).strip() if title_match else ""
    description = desc_match.group(1).strip() if desc_match else ""
    return title, description


class PreviewService:
    """Baseline URL preview fetcher lacking SSRF, redirect, and DNS rebinding controls."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dns_resolver: Callable[[str], list[str]] = (
            settings.preview_dns_resolver or default_dns_resolver
        )
        self.http_transport: Callable[..., dict[str, Any]] = (
            settings.preview_http_transport or default_http_transport
        )

    def set_resolver(self, resolver: Callable[[str], list[str]]) -> None:
        self.dns_resolver = resolver

    def set_transport(self, transport: Callable[..., dict[str, Any]]) -> None:
        self.http_transport = transport

    def fetch_preview(self, url: str) -> dict[str, Any]:
        # Baseline flaw: no scheme allowlist, no private/metadata IP block,
        # no IP pinning, and follows redirects blindly!
        current_url = url
        for _ in range(10):
            try:
                resp = self.http_transport(
                    current_url, resolved_ip=None, resolver=self.dns_resolver
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Preview fetch failed: {exc}",
                ) from exc

            code = int(resp.get("status_code", 200))
            if code in (301, 302, 303, 307, 308):
                location = resp.get("headers", {}).get("location")
                if not location:
                    break
                current_url = urljoin(current_url, location)
                continue

            title, description = _extract_metadata(str(resp.get("body", "")))
            return {
                "url": current_url,
                "title": title,
                "description": description,
                "status_code": code,
            }

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Too many redirects",
        )
