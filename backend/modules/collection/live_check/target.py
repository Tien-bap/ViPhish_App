"""Standard-library HTTP(S) target validation shared by collectors and tasks."""

import ipaddress
from urllib.parse import urlsplit


class UnsafeTarget(ValueError):
    pass


def public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise UnsafeTarget("Destination is not a numeric IP") from None
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified
            or getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)
            or getattr(ip, "teredo", None)):
        raise UnsafeTarget("Nonpublic or transition IP rejected")
    if ip.version == 6 and any(ip in ipaddress.ip_network(network)
                               for network in ("64:ff9b::/96", "64:ff9b:1::/48")):
        raise UnsafeTarget("NAT64 destination rejected")
    if str(ip) == "168.63.129.16":
        raise UnsafeTarget("Cloud platform endpoint rejected")
    return ip


def target(url):
    if (not isinstance(url, str) or not url
            or any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url):
        raise UnsafeTarget("Invalid URL characters")
    try:
        parts = urlsplit(url)
        if (parts.scheme.lower() not in ("http", "https") or not parts.hostname
                or parts.username is not None or parts.password is not None):
            raise UnsafeTarget("Only HTTP(S) URLs without credentials allowed")
        host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        if not 1 <= port <= 65535 or "%" in host:
            raise UnsafeTarget("Invalid hostname or port")
    except (ValueError, UnicodeError) as exc:
        raise UnsafeTarget("Invalid URL authority") from exc
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        public_ip(host)
    elif ("." not in host or host == "localhost"
          or host.endswith((".localhost", ".local", ".internal", ".localdomain", ".lan", ".home"))
          or host in {"metadata.goog", "metadata.google.internal", "instance-data.ec2.internal"}):
        raise UnsafeTarget("Local/metadata hostname rejected")
    return host, port
