from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class ShareAccessLevel(str, Enum):
    NONE = "No"
    READ = "Read"
    WRITE = "Write"


@dataclass
class Credentials:
    username: str
    password: str
    domain: str
    domain_dns: str
    dc_host: Optional[str] = None

    @property
    def domain_netbios(self) -> str:
        return self.domain.split(".", 1)[0].upper()

    @property
    def domain_dn(self) -> str:
        return ",".join(f"DC={part}" for part in self.domain_dns.lower().split("."))

    @property
    def ldap_user(self) -> str:
        if "\\" in self.username or "@" in self.username:
            return self.username
        return f"{self.domain_netbios}\\{self.username}"


@dataclass
class ScanOptions:
    max_workers: int = 25
    ping_timeout_sec: float = 1.0
    smb_port_timeout_sec: float = 2.0
    crawl_depth: int = 5
    max_files_per_share: int = 500
    skip_admin_shares_crawl: bool = True
    test_null_session: bool = True
    output_base: str = "."
    output_folder_name: str = ""
    # Optional target list file (one IP or hostname per line). When set, AD
    # computer discovery is skipped and only these targets are scanned.
    targets_file: str = ""
    targets: list = field(default_factory=list)


@dataclass
class SubnetRecord:
    site: str
    subnet: str
    description: str
    when_created: str
    when_changed: str
    distinguished_name: str


@dataclass
class ComputerRecord:
    computer_name: str
    dns_hostname: str
    operating_system: str
    service_pack: str
    ip_address: str = ""
    pingable: bool = False
    port_445_open: bool = False
    port_139_open: bool = False
    smb_port: int = 445  # the SMB port that is actually reachable (445 preferred, else 139)
    smb_reachable: bool = False
    auth_ok: bool = False
    auth_status: str = ""  # human-readable auth outcome / failure reason

    @property
    def smb_open(self) -> bool:
        return self.port_445_open or self.port_139_open


@dataclass
class ShareAce:
    identity: str
    sid: str
    rights: str
    ace_type: str  # Allow / Deny


@dataclass
class ShareRecord:
    computer_name: str
    ip_address: str
    share_name: str
    share_desc: str
    share_type: str
    share_access: ShareAccessLevel = ShareAccessLevel.NONE
    null_session_read: bool = False
    guest_read: bool = False
    excessive_identity: str = ""
    share_path: str = ""
    # Share-level ACL (from NetrShareGetInfo level 502 security descriptor)
    acl: list = field(default_factory=list)  # list[ShareAce]
    everyone_access: str = ""  # rights granted to Everyone, if any
    authenticated_users_access: str = ""  # rights granted to Authenticated Users
    anonymous_access: str = ""  # rights granted to Anonymous
    is_high_risk: bool = False


@dataclass
class FileEntry:
    computer_name: str
    ip_address: str
    share_name: str
    relative_path: str
    is_directory: bool
    size: int = 0


@dataclass
class SecretFinding:
    computer_name: str
    ip_address: str
    share_name: str
    file_path: str
    rule: str  # which pattern matched
    match: str  # redacted/snippet of the match
    line_no: int = 0


@dataclass
class ScanSession:
    credentials: Credentials
    options: ScanOptions
    started_at: datetime = field(default_factory=datetime.now)
    output_dir: str = ""

    def timestamp_folder(self) -> str:
        from bloodshare import OUTPUT_FOLDER_PREFIX

        return self.started_at.strftime(f"{OUTPUT_FOLDER_PREFIX}-%m%d%Y%H%M%S")