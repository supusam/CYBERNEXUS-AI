import ipaddress
import socket
from urllib.parse import urlparse

class ScopeError(ValueError):
    pass

def validate_target(url: str, allowed_hosts: set[str]) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ScopeError("Target must be an absolute http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ScopeError("Credentials in target URLs are not permitted")
    host = parsed.hostname.rstrip(".").lower()
    if host not in allowed_hosts:
        raise ScopeError(f"Host '{host}' is not in the configured authorization allowlist")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))}
    except socket.gaierror as exc:
        raise ScopeError("Target hostname could not be resolved") from exc
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if ip.is_loopback:
            continue
        if not ip.is_global or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ScopeError("Target resolves to a non-public or restricted address")
    return url

def require_safe_archive_path(name: str) -> str:
    from pathlib import PurePosixPath
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ScopeError("Archive contains an unsafe path")
    if name.startswith(("/", "\\")) or "\\" in name:
        raise ScopeError("Archive contains an unsafe path")
    return str(path)
