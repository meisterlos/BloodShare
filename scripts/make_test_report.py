"""Generate a BloodShare sample report with representative data (no network)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from bloodshare.exporters import csv_export
from bloodshare.exporters.html_report import build_html_report
from bloodshare.models import (
    ComputerRecord,
    Credentials,
    FileEntry,
    ScanOptions,
    ScanSession,
    SecretFinding,
    ShareAccessLevel,
    ShareAce,
    ShareRecord,
    SubnetRecord,
)


def main() -> None:
    creds = Credentials("auditor", "******", "corp", "corp.local", "10.10.10.10")
    opts = ScanOptions(output_folder_name="BloodShare-SAMPLE")
    session = ScanSession(creds, opts)

    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    session.output_dir = os.path.join(base, "BloodShare-SAMPLE")
    results = os.path.join(session.output_dir, "Results")
    os.makedirs(results, exist_ok=True)

    subnets = [
        SubnetRecord("HQ", "10.10.0.0/16", "Head Office", "02/14/2020 10:00:00", "", ""),
        SubnetRecord("DC", "10.20.0.0/16", "Datacenter", "05/01/2021 09:30:00", "", ""),
        SubnetRecord("BR", "10.30.5.0/24", "Branch - Izmir", "08/08/2023 06:00:00", "", ""),
    ]

    computers = [
        ComputerRecord("DC01.corp.local", "DC01.corp.local", "Windows Server 2022 Standard", "",
                       ip_address="10.20.0.10", pingable=True, port_445_open=True, auth_ok=True, auth_status="Authenticated"),
        ComputerRecord("FS01.corp.local", "FS01.corp.local", "Windows Server 2019 Standard", "",
                       ip_address="10.20.0.21", pingable=True, port_445_open=True, auth_ok=True, auth_status="Authenticated"),
        ComputerRecord("APP02.corp.local", "APP02.corp.local", "Windows Server 2019 Standard", "",
                       ip_address="10.20.0.35", pingable=True, port_445_open=True, auth_ok=True, auth_status="Authenticated"),
        ComputerRecord("WS045.corp.local", "WS045.corp.local", "Windows 11 Enterprise", "",
                       ip_address="10.10.4.45", pingable=True, port_445_open=True, auth_ok=False, auth_status="Invalid username or password"),
        ComputerRecord("LEGACY.corp.local", "LEGACY.corp.local", "Windows Server 2008 R2", "",
                       ip_address="10.30.5.9", pingable=True, port_445_open=False, port_139_open=True, smb_port=139,
                       auth_ok=True, auth_status="Authenticated (SMB/139)"),
        ComputerRecord("PRN01.corp.local", "PRN01.corp.local", "Windows Server 2016 Standard", "",
                       ip_address="10.20.0.60", pingable=True, port_445_open=False, auth_ok=False, auth_status=""),
    ]

    everyone_full = [ShareAce("Everyone", "S-1-1-0", "Full Control", "Allow")]
    auth_read = [ShareAce("Authenticated Users", "S-1-5-11", "Read", "Allow")]
    anon_read = [ShareAce("Anonymous Logon", "S-1-5-7", "Read", "Allow"),
                 ShareAce("Everyone", "S-1-1-0", "Read", "Allow")]

    shares = [
        ShareRecord("DC01.corp.local", "10.20.0.10", "NETLOGON", "Logon server share", "0",
                    ShareAccessLevel.READ, share_path=r"\\DC01\NETLOGON", acl=auth_read,
                    authenticated_users_access="Read"),
        ShareRecord("DC01.corp.local", "10.20.0.10", "SYSVOL", "Logon server share", "0",
                    ShareAccessLevel.READ, share_path=r"\\DC01\SYSVOL", acl=auth_read,
                    authenticated_users_access="Read"),
        ShareRecord("FS01.corp.local", "10.20.0.21", "Finance", "Finance department", "0",
                    ShareAccessLevel.WRITE, share_path=r"\\FS01\Finance", acl=everyone_full,
                    everyone_access="Full Control", is_high_risk=True),
        ShareRecord("FS01.corp.local", "10.20.0.21", "Public", "", "0",
                    ShareAccessLevel.READ, share_path=r"\\FS01\Public", acl=auth_read,
                    authenticated_users_access="Read"),
        ShareRecord("FS01.corp.local", "10.20.0.21", "Backups$", "Hidden backups", "0",
                    ShareAccessLevel.READ, share_path=r"\\FS01\Backups$", acl=everyone_full,
                    everyone_access="Full Control", is_high_risk=True),
        ShareRecord("APP02.corp.local", "10.20.0.35", "WebRoot", "IIS web root", "0",
                    ShareAccessLevel.WRITE, share_path=r"\\APP02\WebRoot", acl=auth_read,
                    authenticated_users_access="Change (Read/Write)", is_high_risk=True),
        ShareRecord("APP02.corp.local", "10.20.0.35", "Logs", "", "0",
                    ShareAccessLevel.READ, share_path=r"\\APP02\Logs", acl=anon_read,
                    everyone_access="Read", anonymous_access="Read", null_session_read=True, is_high_risk=True),
        ShareRecord("DC01.corp.local", "10.20.0.10", "C$", "Default share", "2147483648",
                    ShareAccessLevel.NONE, share_path=r"\\DC01\C$"),
    ]

    files = [
        FileEntry("FS01.corp.local", "10.20.0.21", "Finance", "2026/Q4/salaries.xlsx", False, 48213),
        FileEntry("FS01.corp.local", "10.20.0.21", "Finance", "vpn_credentials.txt", False, 312),
        FileEntry("APP02.corp.local", "10.20.0.35", "WebRoot", "web.config", False, 2048),
        FileEntry("APP02.corp.local", "10.20.0.35", "WebRoot", "appsettings.json", False, 1536),
        FileEntry("FS01.corp.local", "10.20.0.21", "Backups$", "sql/backup_2026.bak", False, 10485760),
        FileEntry("APP02.corp.local", "10.20.0.35", "Logs", "iis/u_ex260101.log", False, 91234),
    ]
    interesting = [f for f in files if f.relative_path.endswith((".config", ".json", ".txt", ".bak"))]

    secrets = [
        SecretFinding("APP02.corp.local", "10.20.0.35", "WebRoot", "web.config", "connectionString",
                      "Server=10.20.0.50;User Id=sa;Password=S3rv3r#2026;", 14),
        SecretFinding("APP02.corp.local", "10.20.0.35", "WebRoot", "appsettings.json", "password",
                      "P@ssw0rd!2026", 22),
        SecretFinding("FS01.corp.local", "10.20.0.21", "Finance", "vpn_credentials.txt", "password",
                      "vpnAdmin2023!", 3),
        SecretFinding("APP02.corp.local", "10.20.0.35", "WebRoot", "deploy.ps1", "api_key",
                      "AKIA5ZX9QMPLE7KQDEMO", 47),
    ]

    domain = creds.domain_dns
    csv_export.export_subnets(results, domain, subnets)
    csv_export.export_computers(results, domain, computers)
    csv_export.export_computers_pingable(results, domain, computers)
    csv_export.export_computers_open445(results, domain, computers)
    csv_export.export_auth_results(results, domain, computers)
    csv_export.export_shares_inventory(results, domain, shares)
    csv_export.export_shares_privileges(results, domain, shares, ShareAccessLevel.READ)
    csv_export.export_shares_privileges(results, domain, shares, ShareAccessLevel.WRITE)
    csv_export.export_shares_acl(results, domain, shares)
    csv_export.export_shares_high_risk(results, domain, shares)
    csv_export.export_secrets(results, domain, secrets)
    csv_export.export_directory_listings(results, domain, files, opts.crawl_depth)
    csv_export.export_interesting_files(results, domain, interesting)

    html_path = os.path.join(session.output_dir, f"Summary-Report-{domain}.html")
    build_html_report(session, subnets, computers, shares, files, interesting, secrets, html_path)
    print(html_path)


if __name__ == "__main__":
    main()