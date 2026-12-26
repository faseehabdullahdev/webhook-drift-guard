"""Security helpers for outbound URL (SSRF) validation, URL redaction, and header hygiene."""

import ipaddress
import socket
from urllib.parse import urlparse

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
    }
)

BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-hub-signature",
        "x-hub-signature-256",
        "stripe-signature",
    }
)

_FORBIDDEN_URL_CHARS = ("\r", "\n", "\t", " ")


def _normalize_ip(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, zoned, IPv4-mapped IPv6, or inet_aton IPv4 literals."""
    candidate = raw_host.split("%", 1)[0]
    try:
        parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(candidate)
    except ValueError:
        try:
            packed = socket.inet_aton(candidate)
        except OSError:
            return None
        parsed_ip = ipaddress.IPv4Address(packed)
    if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
        return parsed_ip.ipv4_mapped
    return parsed_ip


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def redact_url(url: str) -> str:
    """Return scheme://host[:port] without userinfo, path tokens, or query secrets."""
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not scheme or not host:
            return "<invalid-url>"
        formatted_host = f"[{host}]" if ":" in host else host
        port = parsed.port
    except ValueError:
        return "<invalid-url>"
    if port is not None:
        return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


def validate_outbound_url(
    url: str,
    *,
    allow_private_targets: bool = True,
    resolve_dns: bool = False,
) -> str:
    """Validate an outbound webhook or alert URL against SSRF risks.

    Unconditionally requires http/https, rejects embedded credentials and
    whitespace/control characters, and blocks cloud metadata hosts/IPs.
    When ``allow_private_targets`` is False, also rejects loopback, private,
    link-local, multicast, reserved, and unspecified IPs (including via DNS
    resolution when ``resolve_dns`` is True).
    """
    if not url or any(ch in url for ch in _FORBIDDEN_URL_CHARS):
        raise ValueError("Invalid URL: must be a non-empty http:// or https:// URL.")

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Invalid URL: must use http:// or https:// with a valid host.")

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
    ):
        raise ValueError("Invalid URL: embedded credentials (userinfo) are not allowed.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL: malformed port.") from exc

    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        raise ValueError("Invalid URL: must use http:// or https:// with a valid host.")

    if hostname in BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Invalid URL: cloud metadata host '{hostname}' is blocked.")

    literal_ip = _normalize_ip(hostname)
    if literal_ip is not None:
        if literal_ip in BLOCKED_METADATA_IPS:
            raise ValueError(f"Invalid URL: cloud metadata IP '{literal_ip}' is blocked.")
        if not allow_private_targets and _is_disallowed_ip(literal_ip):
            raise ValueError(
                f"Invalid URL: target IP '{literal_ip}' is not allowed when "
                "allow_private_targets=false."
            )
        return url

    if not allow_private_targets and (hostname == "localhost" or hostname.endswith(".localhost")):
        raise ValueError(
            f"Invalid URL: loopback host '{hostname}' is not allowed when "
            "allow_private_targets=false."
        )

    if resolve_dns:
        lookup_port = port if port is not None else (443 if scheme == "https" else 80)
        try:
            addrinfo = socket.getaddrinfo(hostname, lookup_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            if not allow_private_targets:
                raise ValueError(f"Invalid URL: failed to resolve host '{hostname}'.") from exc
            return url

        for entry in addrinfo:
            raw_addr = str(entry[4][0])
            resolved_ip = _normalize_ip(raw_addr)
            if resolved_ip is None:
                continue
            if resolved_ip in BLOCKED_METADATA_IPS:
                raise ValueError(
                    f"Invalid URL: host '{hostname}' resolves to blocked cloud metadata IP "
                    f"'{resolved_ip}'."
                )
            if not allow_private_targets and _is_disallowed_ip(resolved_ip):
                raise ValueError(
                    f"Invalid URL: host '{hostname}' resolves to disallowed IP '{resolved_ip}'."
                )

    return url


ensure_safe_target_url = validate_outbound_url
