from __future__ import annotations

import re
import ssl
from typing import List, Optional, Tuple

from ldap3 import ALL, NTLM, SIMPLE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from bloodshare.models import ComputerRecord, Credentials, SubnetRecord

# The method that last succeeded, surfaced to the UI for transparency.
last_bind_method: str = ""


def _format_ad_time(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "strftime"):
        return value.strftime("%m/%d/%Y %H:%M:%S")
    return str(value)


def _can_search(conn: Connection) -> bool:
    """Confirm the bound connection can actually run operations.

    A DC that requires signing may accept an unsigned bind yet reject searches,
    so we verify by reading the rootDSE before trusting the connection.
    """
    try:
        conn.search(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope="BASE",
            attributes=["defaultNamingContext"],
        )
        return bool(conn.result and conn.result.get("result") == 0)
    except Exception:
        return False


def _try_bind(
    dc_host: str,
    creds: Credentials,
    *,
    port: int,
    use_ssl: bool,
    start_tls: bool,
    auth,
    user: str,
) -> Optional[Connection]:
    try:
        tls = Tls(validate=ssl.CERT_NONE) if (use_ssl or start_tls) else None
        server = Server(
            dc_host,
            port=port,
            use_ssl=use_ssl,
            tls=tls,
            get_info=ALL,
            connect_timeout=10,
        )
        conn = Connection(
            server,
            user=user,
            password=creds.password,
            authentication=auth,
            receive_timeout=30,
        )
        if not conn.bind():
            return None
        if start_tls and not use_ssl:
            if not conn.start_tls():
                return None
        if not _can_search(conn):
            try:
                conn.unbind()
            except Exception:
                pass
            return None
        return conn
    except Exception:
        return None


def _bind_attempts(creds: Credentials, dc_host: str):
    """Ordered fallback chain so we work across DC hardening levels.

    1. LDAP 389 + NTLM (works when LDAP signing is NOT required — fast path).
    2. LDAP 389 + STARTTLS + NTLM (TLS channel satisfies 'require signing').
    3. LDAPS 636 + NTLM (TLS; works when 389 is filtered or channel binding on).
    4. LDAPS 636 + SIMPLE bind (UPN) as a last resort.
    """
    upn = creds.username if "@" in creds.username else f"{creds.username}@{creds.domain_dns}"
    return [
        ("LDAP/389 NTLM (unsigned)", dict(port=389, use_ssl=False, start_tls=False, auth=NTLM, user=creds.ldap_user)),
        ("LDAP/389 STARTTLS NTLM", dict(port=389, use_ssl=False, start_tls=True, auth=NTLM, user=creds.ldap_user)),
        ("LDAPS/636 NTLM", dict(port=636, use_ssl=True, start_tls=False, auth=NTLM, user=creds.ldap_user)),
        ("LDAPS/636 SIMPLE (UPN)", dict(port=636, use_ssl=True, start_tls=False, auth=SIMPLE, user=upn)),
        # Global Catalog fallbacks for when 389/636 are filtered but GC is open.
        ("GC/3268 NTLM", dict(port=3268, use_ssl=False, start_tls=False, auth=NTLM, user=creds.ldap_user)),
        ("GC/3269 NTLM (TLS)", dict(port=3269, use_ssl=True, start_tls=False, auth=NTLM, user=creds.ldap_user)),
    ]


def connect_ldap(creds: Credentials, dc_host: str) -> Connection:
    """Bind to the DC, trying progressively stronger transports.

    Raises LDAPException if every method fails.
    """
    global last_bind_method
    errors: List[str] = []
    for label, kwargs in _bind_attempts(creds, dc_host):
        conn = _try_bind(dc_host, creds, **kwargs)
        if conn is not None:
            last_bind_method = label
            return conn
        errors.append(label)
    raise LDAPException(
        "All LDAP bind methods failed (" + ", ".join(errors) + "). "
        "Check credentials, or that LDAP/LDAPS (389/636) is reachable on the DC."
    )


def fetch_subnets(conn: Connection, domain_dn: str) -> List[SubnetRecord]:
    base = f"CN=Sites,CN=Configuration,{domain_dn}"
    records: List[SubnetRecord] = []
    conn.search(
        search_base=base,
        search_filter="(objectClass=subnet)",
        search_scope=SUBTREE,
        attributes=["cn", "description", "whenCreated", "whenChanged", "distinguishedName"],
    )
    for entry in conn.entries:
        cn = str(entry.cn) if entry.cn else ""
        desc = str(entry.description) if entry.description else ""
        dn = str(entry.entry_dn)
        site = ""
        m = re.search(r"CN=([^,]+),CN=Subnets", dn, re.I)
        if m:
            site = m.group(1)
        records.append(
            SubnetRecord(
                site=site,
                subnet=cn,
                description=desc,
                when_created=_format_ad_time(entry.whenCreated.value if entry.whenCreated else None),
                when_changed=_format_ad_time(entry.whenChanged.value if entry.whenChanged else None),
                distinguished_name=dn,
            )
        )
    return records


def fetch_computers(conn: Connection, domain_dn: str, domain_dns: str) -> List[ComputerRecord]:
    records: List[ComputerRecord] = []
    page_size = 500
    cookie = None
    while True:
        conn.search(
            search_base=domain_dn,
            search_filter="(&(objectCategory=computer)(objectClass=computer))",
            search_scope=SUBTREE,
            attributes=["name", "dNSHostName", "operatingSystem", "operatingSystemServicePack"],
            paged_size=page_size,
            paged_cookie=cookie,
        )
        for entry in conn.entries:
            name = str(entry.name) if entry.name else ""
            dns = str(entry.dNSHostName) if entry.dNSHostName else name
            if dns and "." not in dns:
                dns = f"{dns}.{domain_dns.lower()}"
            os_name = str(entry.operatingSystem) if entry.operatingSystem else ""
            sp = str(entry.operatingSystemServicePack) if entry.operatingSystemServicePack else ""
            computer_name = dns if dns else name
            records.append(
                ComputerRecord(
                    computer_name=computer_name,
                    dns_hostname=dns or name,
                    operating_system=os_name,
                    service_pack=sp,
                )
            )
        controls = conn.result.get("controls", {})
        cookie = controls.get("1.2.840.113556.1.4.319", {}).get("value", {}).get("cookie")
        if not cookie:
            break
    return records


def ldap_health_check(creds: Credentials, dc_host: str) -> Tuple[bool, str]:
    try:
        conn = connect_ldap(creds, dc_host)
        conn.unbind()
        return True, last_bind_method or "LDAP bind successful"
    except LDAPException as exc:
        return False, f"LDAP error: {exc}"
    except Exception as exc:
        return False, str(exc)