"""
Guard against server-side request forgery (SSRF).

Every URL the scraper fetches (the one passed to register_url, every link it
follows, every redirect hop and every request a rendered page makes) must
point to a public internet address. Loopback, private, link-local (including
cloud metadata at 169.254.169.254), multicast, reserved and unspecified
addresses are refused.
"""
import ipaddress
import socket
from typing import Optional
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}


class UnsafeURLError(ValueError):
    """Raised when a URL points somewhere the scraper must not reach."""


def _is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must be judged as the IPv4 address.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(url: Optional[str]) -> str:
    """
    Return the URL unchanged if it is safe to fetch, else raise UnsafeURLError.

    The host is resolved and every address it resolves to must be public,
    so a public name that points at an internal address is refused too.
    """
    if not url:
        raise UnsafeURLError("Empty URL")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise UnsafeURLError(f"Scheme not allowed: {parsed.scheme or '(none)'}")

    host = parsed.hostname
    if not host:
        raise UnsafeURLError("URL has no host")
    if parsed.username or parsed.password:
        raise UnsafeURLError("Credentials in URLs are not allowed")

    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        raise UnsafeURLError("Invalid port")

    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UnsafeURLError(f"Could not resolve host: {host}")

    if not infos:
        raise UnsafeURLError(f"Could not resolve host: {host}")

    for info in infos:
        address = info[4][0].split("%", 1)[0]  # drop IPv6 zone id
        if not _is_public_ip(ipaddress.ip_address(address)):
            raise UnsafeURLError(f"Host {host} resolves to a non-public address")

    return url


def is_public_url(url: Optional[str]) -> bool:
    try:
        validate_public_url(url)
        return True
    except UnsafeURLError:
        return False
