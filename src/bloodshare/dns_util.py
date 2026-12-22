from __future__ import annotations

import ipaddress
import socket
from typing import List, Optional

try:
    from dns import resolver
except ImportError:
    resolver = None

# DNS server (typically the domain controller) used to resolve AD hostnames.
# Kali rarely points at the AD DNS by default, so hostnames would otherwise fail
# to resolve and every host would look unreachable.
_AD_NAMESERVER: Optional[str] = None


def set_ad_nameserver(server: Optional[str]) -> None:
    global _AD_NAMESERVER
    _AD_NAMESERVER = server or None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ad_resolver() -> Optional["resolver.Resolver"]:
    if resolver is None or not _AD_NAMESERVER:
        return None
    try:
        res = resolver.Resolver(configure=False)
        res.nameservers = [_AD_NAMESERVER]
        res.lifetime = 3.0
        res.timeout = 3.0
        return res
    except Exception:
        return None


def find_domain_controllers(domain_dns: str) -> List[str]:
    """Resolve LDAP SRV records for domain controllers."""
    hosts: List[str] = []
    if resolver is not None:
        try:
            answers = resolver.resolve(f"_ldap._tcp.dc._msdcs.{domain_dns}", "SRV")
            for rdata in answers:
                target = str(rdata.target).rstrip(".")
                if target not in hosts:
                    hosts.append(target)
        except Exception:
            pass
    if not hosts:
        try:
            answers = resolver.resolve(domain_dns, "A") if resolver else []
            for rdata in answers:
                hosts.append(str(rdata))
        except Exception:
            pass
    if not hosts:
        hosts.append(domain_dns)
    return hosts


def resolve_host(hostname: str) -> str:
    hostname = hostname.strip().rstrip(".")
    if not hostname:
        return ""
    if _is_ip(hostname):
        return hostname

    # 1) Prefer the AD DNS server (domain controller) when available.
    ad = _ad_resolver()
    if ad is not None:
        try:
            answer = ad.resolve(hostname, "A")
            for rdata in answer:
                return str(rdata)
        except Exception:
            pass

    # 2) Fall back to the local resolver.
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return ""


def pick_dc(preferred: Optional[str], domain_dns: str) -> str:
    if preferred:
        preferred = preferred.strip()
        if preferred:
            return preferred
    dcs = find_domain_controllers(domain_dns)
    return dcs[0] if dcs else domain_dns