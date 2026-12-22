from __future__ import annotations

import csv
import os
from typing import Iterable, List

from bloodshare.models import (
    ComputerRecord,
    FileEntry,
    SecretFinding,
    ShareAccessLevel,
    ShareRecord,
    SubnetRecord,
)


def _write_csv(path: str, headers: List[str], rows: Iterable[List[str]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, quoting=csv.QUOTE_ALL)
        writer.writerow(headers)
        for row in rows:
            writer.writerow(row)


def export_subnets(results_dir: str, domain: str, subnets: List[SubnetRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Domain-Subnets.csv")
    _write_csv(
        path,
        ["Site", "Subnet", "Description", "whencreated", "whenchanged", "distinguishedname"],
        [
            [s.site, s.subnet, s.description, s.when_created, s.when_changed, s.distinguished_name]
            for s in subnets
        ],
    )
    return path


def export_computers(results_dir: str, domain: str, computers: List[ComputerRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Domain-Computers.csv")
    _write_csv(
        path,
        ["ComputerName", "OperatingSystem", "ServicePack", "IpAddress", "DnsHostName"],
        [
            [c.computer_name, c.operating_system, c.service_pack, c.ip_address, c.dns_hostname]
            for c in computers
        ],
    )
    return path


def export_auth_results(results_dir: str, domain: str, computers: List[ComputerRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Domain-Computers-Auth-Results.csv")
    subset = [c for c in computers if c.port_445_open]
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "Authenticated", "Status"],
        [
            [c.computer_name, c.ip_address, "Yes" if c.auth_ok else "No", c.auth_status]
            for c in subset
        ],
    )
    return path


def export_computers_pingable(results_dir: str, domain: str, computers: List[ComputerRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Domain-Computers-Pingable.csv")
    subset = [c for c in computers if c.pingable]
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "Pingable"],
        [[c.computer_name, c.ip_address, "Yes"] for c in subset],
    )
    return path


def export_computers_open445(results_dir: str, domain: str, computers: List[ComputerRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Domain-Computers-Open445.csv")
    subset = [c for c in computers if c.port_445_open]
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "445status"],
        [[c.computer_name, c.ip_address, "Open"] for c in subset],
    )
    return path


def export_shares_inventory(results_dir: str, domain: str, shares: List[ShareRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Inventory-All.csv")
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "ShareName", "ShareDesc", "Sharetype", "ShareAccess"],
        [
            [
                s.computer_name,
                s.ip_address,
                s.share_name,
                s.share_desc,
                s.share_type,
                "Yes" if s.share_access != ShareAccessLevel.NONE else "No",
            ]
            for s in shares
        ],
    )
    return path


def export_shares_privileges(results_dir: str, domain: str, shares: List[ShareRecord], level: ShareAccessLevel) -> str:
    label = {ShareAccessLevel.READ: "Read", ShareAccessLevel.WRITE: "Write"}[level]
    path = os.path.join(results_dir, f"{domain}-Shares-Inventory-Excessive-Privileges-{label}.csv")
    subset = [s for s in shares if s.share_access == level]
    _write_csv(
        path,
        [
            "ComputerName", "IpAddress", "ShareName", "SharePath", "ShareDescription",
            "ShareType", "ShareAccess", "FileSystemRights", "IdentityReference",
            "NullSessionReadable", "GuestReadable",
        ],
        [
            [
                s.computer_name,
                s.ip_address,
                s.share_name,
                s.share_path,
                s.share_desc,
                s.share_type,
                "Yes",
                level.value,
                s.excessive_identity or "Authenticated Users",
                "Yes" if s.null_session_read else "No",
                "Yes" if s.guest_read else "No",
            ]
            for s in subset
        ],
    )
    return path


def export_shares_acl(results_dir: str, domain: str, shares: List[ShareRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Inventory-All-ACL.csv")
    rows = []
    for s in shares:
        if not s.acl:
            continue
        for ace in s.acl:
            rows.append(
                [
                    s.computer_name,
                    s.ip_address,
                    s.share_name,
                    s.share_path,
                    ace.identity,
                    ace.sid,
                    ace.rights,
                    ace.ace_type,
                ]
            )
    _write_csv(
        path,
        [
            "ComputerName", "IpAddress", "ShareName", "SharePath",
            "IdentityReference", "IdentitySID", "FileSystemRights", "AccessControlType",
        ],
        rows,
    )
    return path


def export_shares_high_risk(results_dir: str, domain: str, shares: List[ShareRecord]) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Inventory-Excessive-Privileges-HighRisk.csv")
    subset = [s for s in shares if s.is_high_risk]
    _write_csv(
        path,
        [
            "ComputerName", "IpAddress", "ShareName", "SharePath", "ShareAccess",
            "EveryoneAccess", "AuthenticatedUsersAccess", "AnonymousAccess", "NullSessionReadable",
        ],
        [
            [
                s.computer_name, s.ip_address, s.share_name, s.share_path, s.share_access.value,
                s.everyone_access, s.authenticated_users_access, s.anonymous_access,
                "Yes" if s.null_session_read else "No",
            ]
            for s in subset
        ],
    )
    return path


def export_secrets(results_dir: str, domain: str, findings: List[SecretFinding]) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Extracted-Secrets.csv")
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "ShareName", "FilePath", "Rule", "Match", "Line"],
        [
            [f.computer_name, f.ip_address, f.share_name, f.file_path, f.rule, f.match, str(f.line_no)]
            for f in findings
        ],
    )
    return path


def export_directory_listings(results_dir: str, domain: str, files: List[FileEntry], depth: int) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Directory-Listings-Depth-{depth}.csv")
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "ShareName", "RelativePath", "IsDirectory", "SizeBytes"],
        [
            [f.computer_name, f.ip_address, f.share_name, f.relative_path, "Yes" if f.is_directory else "No", str(f.size)]
            for f in files
        ],
    )
    return path


def export_interesting_files(results_dir: str, domain: str, files: List[FileEntry]) -> str:
    path = os.path.join(results_dir, f"{domain}-Shares-Interesting-Files.csv")
    _write_csv(
        path,
        ["ComputerName", "IpAddress", "ShareName", "FilePath", "SizeBytes"],
        [
            [f.computer_name, f.ip_address, f.share_name, f.relative_path, str(f.size)]
            for f in files
            if not f.is_directory
        ],
    )
    return path