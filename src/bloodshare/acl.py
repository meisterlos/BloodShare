"""Share-level ACL analysis via MS-SRVS NetrShareGetInfo (level 502).

Reads the share security descriptor from the remote host and decodes the DACL
so we can tell whether a share is left open to Everyone / Authenticated Users /
Anonymous, and with what rights (Read / Change / Full Control).
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from impacket.dcerpc.v5 import srvs, transport
from impacket.ldap import ldaptypes

from bloodshare.models import Credentials, ShareAce
from bloodshare.smb import _connect

# Well-known SIDs we care about for "excessive access" findings.
WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-3-0": "Creator Owner",
}

# Rights bitmasks (file/share access mask, MS-DTYP 2.4.3).
_FULL = 0x001F01FF
_GENERIC_ALL = 0x10000000
_WRITE_BITS = 0x00000006 | 0x00000100 | 0x40000000  # WRITE_DATA|APPEND|WRITE_ATTR|GENERIC_WRITE
_READ_BITS = 0x00000001 | 0x00000080 | 0x80000000  # READ_DATA|READ_ATTR|GENERIC_READ
_CHANGE = 0x001301BF


def _rights_label(mask: int) -> str:
    if mask & _GENERIC_ALL or (mask & _FULL) == _FULL:
        return "Full Control"
    if mask & _WRITE_BITS:
        return "Change (Read/Write)"
    if mask & _READ_BITS:
        return "Read"
    return f"Special (0x{mask:08X})"


def _sid_to_name(sid: str) -> str:
    return WELL_KNOWN_SIDS.get(sid, sid)


def _parse_descriptor(blob: bytes) -> List[ShareAce]:
    aces: List[ShareAce] = []
    try:
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=blob)
    except Exception:
        return aces
    dacl = sd["Dacl"]
    if not dacl:
        # No DACL present means full access for everyone (NULL DACL).
        aces.append(ShareAce(identity="Everyone", sid="S-1-1-0", rights="Full Control (NULL DACL)", ace_type="Allow"))
        return aces
    for ace in dacl.aces:
        try:
            sid = ace["Ace"]["Sid"].formatCanonical()
            mask = ace["Ace"]["Mask"]["Mask"]
        except Exception:
            continue
        ace_type = "Deny" if ace["AceType"] in (0x01, 0x06) else "Allow"
        aces.append(
            ShareAce(
                identity=_sid_to_name(sid),
                sid=sid,
                rights=_rights_label(mask),
                ace_type=ace_type,
            )
        )
    return aces


def get_share_acl(ip: str, share_name: str, creds: Credentials) -> List[ShareAce]:
    """Return the decoded share-level DACL, or [] if unavailable."""
    smb = _connect(ip, creds=creds)
    if not smb:
        return []
    try:
        rpc = transport.SMBTransport(
            smb.getRemoteName(), smb.getRemoteHost(), filename=r"\srvsvc", smb_connection=smb
        )
        dce = rpc.get_dce_rpc()
        dce.connect()
        dce.bind(srvs.MSRPC_UUID_SRVS)
        resp = srvs.hNetrShareGetInfo(dce, share_name, 502)
        info = resp["InfoStruct"]["ShareInfo502"]
        blob = info["shi502_security_descriptor"]
        if not blob:
            return []
        return _parse_descriptor(b"".join(blob) if isinstance(blob, list) else bytes(blob))
    except Exception:
        return []
    finally:
        try:
            smb.logoff()
        except Exception:
            pass


def summarize_excessive(aces: List[ShareAce]) -> Tuple[str, str, str, bool]:
    """Return (everyone, authenticated_users, anonymous, is_high_risk)."""
    everyone = ""
    auth_users = ""
    anon = ""
    for ace in aces:
        if ace.ace_type != "Allow":
            continue
        if ace.sid == "S-1-1-0":
            everyone = ace.rights
        elif ace.sid == "S-1-5-11":
            auth_users = ace.rights
        elif ace.sid == "S-1-5-7":
            anon = ace.rights
    high_risk = bool(
        anon
        or (everyone and "Read" not in everyone[:4] and everyone)
        or (everyone and ("Full" in everyone or "Change" in everyone))
        or ("Full" in auth_users or "Change" in auth_users)
    )
    # Any Everyone/Anonymous allow is noteworthy; full/change is high risk.
    high_risk = bool(anon or "Full" in everyone or "Change" in everyone or "Full" in auth_users or "Change" in auth_users)
    return everyone, auth_users, anon, high_risk