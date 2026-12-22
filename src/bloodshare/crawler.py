from __future__ import annotations

from typing import List

from impacket.smbconnection import SMBConnection

from bloodshare.models import Credentials, FileEntry, ScanOptions, ShareAccessLevel, ShareRecord
from bloodshare.smb import ADMIN_SHARES, _connect

INTERESTING_EXT = {
    ".config", ".xml", ".ini", ".env", ".pem", ".key", ".pfx", ".kdbx",
    ".ps1", ".bat", ".cmd", ".sql", ".rdp", ".vmdk", ".bak",
}


def should_crawl_share(share: ShareRecord, options: ScanOptions) -> bool:
    if share.share_access == ShareAccessLevel.NONE:
        return False
    if options.skip_admin_shares_crawl and share.share_name.upper() in ADMIN_SHARES:
        return False
    return True


def crawl_share(
    share: ShareRecord,
    creds: Credentials,
    options: ScanOptions,
) -> List[FileEntry]:
    entries: List[FileEntry] = []
    smb = _connect(share.ip_address, creds=creds)
    if not smb:
        return entries

    def _walk(path: str, depth: int) -> None:
        if depth > options.crawl_depth or len(entries) >= options.max_files_per_share:
            return
        try:
            items = smb.listPath(share.share_name, f"{path}*")
        except Exception:
            return
        for item in items:
            name = item.get_longname()
            if name in (".", ".."):
                continue
            rel = f"{path}{name}".replace("\\", "/").lstrip("/")
            is_dir = bool(item.is_directory())
            size = int(item.get_filesize() or 0)
            entries.append(
                FileEntry(
                    computer_name=share.computer_name,
                    ip_address=share.ip_address,
                    share_name=share.share_name,
                    relative_path=rel,
                    is_directory=is_dir,
                    size=size,
                )
            )
            if len(entries) >= options.max_files_per_share:
                return
            if is_dir and depth < options.crawl_depth:
                sub = rel if rel.endswith("/") else rel + "/"
                _walk(sub, depth + 1)

    try:
        _walk("", 0)
    finally:
        try:
            smb.logoff()
        except Exception:
            pass
    return entries


def is_interesting_file(path: str) -> bool:
    lower = path.lower()
    if lower.endswith("web.config") or lower.endswith("appsettings.json"):
        return True
    base = lower.rsplit(".", 1)
    if len(base) == 2 and f".{base[1]}" in INTERESTING_EXT:
        return True
    return False