from __future__ import annotations

import secrets
import string
from typing import List, Optional, Tuple

from impacket.smbconnection import SessionError, SMBConnection

from bloodshare.models import Credentials, ShareAccessLevel, ShareRecord

ADMIN_SHARES = {"ADMIN$", "C$", "D$", "E$", "IPC$"}

# SMB transport ports, in preference order. 445 is direct-hosted SMB; 139 is the
# legacy NetBIOS session service used as a fallback when 445 is filtered.
SMB_PORTS = (445, 139)

# Per-IP cache of the SMB port known to be reachable, populated during the
# network probe phase so SMB calls don't retry blocked ports on every connect.
_SMB_PORT_CACHE: dict[str, int] = {}


def register_smb_port(ip: str, port: int) -> None:
    if ip and port:
        _SMB_PORT_CACHE[ip] = port


def _candidate_ports(target: str) -> tuple[int, ...]:
    cached = _SMB_PORT_CACHE.get(target)
    if cached:
        # Try the known-good port first, then the other as a safety net.
        return (cached, *(p for p in SMB_PORTS if p != cached))
    return SMB_PORTS


def _split_user(creds: Credentials) -> tuple[str, str]:
    user = creds.username.split("\\")[-1].split("@")[0]
    domain = creds.domain_netbios
    if "\\" in creds.username:
        domain, user = creds.username.split("\\", 1)
    elif "@" in creds.username:
        user = creds.username.split("@")[0]
    return domain, user


def _connect(
    target: str,
    creds: Optional[Credentials] = None,
    null_session: bool = False,
) -> Optional[SMBConnection]:
    """Open an SMB session, trying 445 then 139 so a blocked port isn't fatal."""
    for port in _candidate_ports(target):
        try:
            timeout = 5 if null_session else 10
            smb = SMBConnection(target, target, sess_port=port, timeout=timeout)
            if null_session:
                smb.login("", "")
            else:
                assert creds is not None
                domain, user = _split_user(creds)
                smb.login(user, creds.password, domain)
            register_smb_port(target, port)
            return smb
        except SessionError:
            # Authentication/authorization reached the service on this port;
            # switching transports won't change the outcome.
            register_smb_port(target, port)
            return None
        except (OSError, Exception):
            # Transport-level failure (port filtered/closed) — try the next port.
            continue
    return None


def test_authenticated_session(ip: str, creds: Credentials) -> bool:
    smb = _connect(ip, creds=creds)
    if smb:
        try:
            smb.logoff()
        except Exception:
            pass
        return True
    return False


# Map common NT status codes to readable reasons for reporting.
_STATUS_REASONS = {
    "STATUS_LOGON_FAILURE": "Invalid username or password",
    "STATUS_ACCOUNT_LOCKED_OUT": "Account locked out",
    "STATUS_ACCOUNT_DISABLED": "Account disabled",
    "STATUS_ACCOUNT_EXPIRED": "Account expired",
    "STATUS_PASSWORD_EXPIRED": "Password expired",
    "STATUS_PASSWORD_MUST_CHANGE": "Password must change",
    "STATUS_ACCESS_DENIED": "Access denied",
    "STATUS_NO_LOGON_SERVERS": "No logon servers available",
    "STATUS_TIME_DIFFERENCE_AT_DC": "Clock skew with DC",
    "STATUS_NOT_SUPPORTED": "Negotiation/auth not supported",
}


def authenticate_with_reason(ip: str, creds: Credentials) -> Tuple[bool, str]:
    """Attempt an authenticated SMB session and return (ok, human-readable reason).

    Tries each SMB transport (445 then 139); a reached-but-rejected login is
    reported with its reason, while transport failures fall through to the next
    port before giving up.
    """
    domain, user = _split_user(creds)
    last_transport_error = "Unreachable (445/139 filtered or closed)"
    for port in _candidate_ports(ip):
        try:
            smb = SMBConnection(ip, ip, sess_port=port, timeout=10)
            smb.login(user, creds.password, domain)
            register_smb_port(ip, port)
            try:
                smb.logoff()
            except Exception:
                pass
            return True, f"Authenticated (SMB/{port})"
        except SessionError as exc:
            register_smb_port(ip, port)
            text = str(exc)
            for code, reason in _STATUS_REASONS.items():
                if code in text:
                    return False, reason
            return False, text.split("(")[0].strip() or "Authentication failed"
        except OSError as exc:
            last_transport_error = f"Unreachable on SMB/{port}: {exc}"
            continue
        except Exception as exc:
            last_transport_error = str(exc)
            continue
    return False, last_transport_error


def list_shares(ip: str, computer_name: str, creds: Credentials) -> Tuple[bool, List[ShareRecord]]:
    smb = _connect(ip, creds=creds)
    if not smb:
        return False, []
    shares: List[ShareRecord] = []
    try:
        for share in smb.listShares():
            raw_name = share["shi1_netname"] or ""
            name = raw_name.rstrip("\x00")
            desc = ""
            if share.get("shi1_remark"):
                desc = share["shi1_remark"].rstrip("\x00")
            stype = str(share.get("shi1_type", ""))
            shares.append(
                ShareRecord(
                    computer_name=computer_name,
                    ip_address=ip,
                    share_name=name,
                    share_desc=desc,
                    share_type=stype,
                    share_path=f"\\\\{computer_name}\\{name}",
                )
            )
    except Exception:
        return True, shares
    finally:
        try:
            smb.logoff()
        except Exception:
            pass
    return True, shares


def assess_share_access(
    ip: str,
    share_name: str,
    creds: Credentials,
    test_null: bool,
) -> Tuple[ShareAccessLevel, bool, bool, str]:
    """Return access level, null_session_read, guest_read, excessive_identity hint."""
    null_read = False
    guest_read = False
    excessive = ""

    if test_null and share_name not in ADMIN_SHARES:
        nsmb = _connect(ip, null_session=True)
        if nsmb:
            try:
                nsmb.listPath(share_name, "*")
                null_read = True
                excessive = "Everyone/Anonymous (null session)"
            except Exception:
                pass
            try:
                nsmb.logoff()
            except Exception:
                pass

    smb = _connect(ip, creds=creds)
    if not smb:
        return ShareAccessLevel.NONE, null_read, guest_read, excessive

    level = ShareAccessLevel.NONE
    try:
        smb.listPath(share_name, "*")
        level = ShareAccessLevel.READ
    except Exception:
        try:
            smb.logoff()
        except Exception:
            pass
        return ShareAccessLevel.NONE, null_read, guest_read, excessive

    if share_name not in ADMIN_SHARES and share_name != "IPC$":
        probe_name = f".write_probe_{''.join(secrets.choice(string.ascii_lowercase) for _ in range(8))}.tmp"
        try:
            # impacket's storeFile loops on the callback until it returns b"";
            # hand the payload over exactly once to avoid an infinite write loop.
            payload = iter([b"smb-share-hunt write permission probe\r\n", b""])

            def _reader(_size: int) -> bytes:
                return next(payload, b"")

            smb.putFile(share_name, probe_name, _reader)
            try:
                smb.deleteFile(share_name, probe_name)
            except Exception:
                pass
            level = ShareAccessLevel.WRITE
        except Exception:
            pass

    try:
        smb.logoff()
    except Exception:
        pass
    return level, null_read, guest_read, excessive