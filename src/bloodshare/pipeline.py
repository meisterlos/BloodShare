from __future__ import annotations

import os

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from bloodshare.crawler import crawl_share, is_interesting_file, should_crawl_share
from bloodshare.dns_util import pick_dc, resolve_host, set_ad_nameserver
from bloodshare.exporters import csv_export
from bloodshare.exporters.html_report import build_html_report
from bloodshare import ldap_client
from bloodshare.ldap_client import connect_ldap, fetch_computers, fetch_subnets
from bloodshare.models import ComputerRecord, FileEntry, ScanSession, ShareAccessLevel, ShareRecord
from bloodshare.probe import enrich_computer, parallel_map
from bloodshare.acl import get_share_acl, summarize_excessive
from bloodshare.secrets_scan import extract_secrets
from bloodshare.smb import assess_share_access, authenticate_with_reason, list_shares
from bloodshare.ui import console, phase_banner, print_completion, print_metrics

_PROGRESS = Progress(
    SpinnerColumn(style="cyan"),
    TextColumn("[progress.description]{task.description}"),
    BarColumn(bar_width=32, complete_style="cyan", finished_style="green"),
    MofNCompleteColumn(),
    TimeElapsedColumn(),
    console=console,
    transient=False,
    expand=False,
)


def run_scan(session: ScanSession) -> str:
    creds = session.credentials
    opts = session.options
    domain_file = creds.domain_dns

    from bloodshare.ui import sanitize_folder_name

    base_dir = os.path.abspath(opts.output_base)
    folder_name = sanitize_folder_name(opts.output_folder_name) or session.timestamp_folder()
    session.output_dir = os.path.join(base_dir, folder_name)
    results_dir = os.path.join(session.output_dir, "Results")
    os.makedirs(results_dir, exist_ok=True)

    use_target_list = bool(opts.targets)

    # Resolve hostnames in a target list via the DC when one was supplied.
    if creds.dc_host:
        set_ad_nameserver(resolve_host(creds.dc_host) or creds.dc_host)

    subnets: list = []

    if use_target_list:
        # —— 1. Target list (skip AD discovery) ——
        phase_banner("1/6", "Target list", f"{len(opts.targets)} hosts from file")
        computers = [
            ComputerRecord(computer_name=t, dns_hostname=t, operating_system="", service_pack="")
            for t in opts.targets
        ]
        console.print(
            f"[green]✓[/green] Using [bold]{len(computers)}[/bold] targets from the provided list "
            "(AD computer discovery skipped)."
        )
    else:
        dc = pick_dc(creds.dc_host, creds.domain_dns)
        # Use the DC as the AD DNS server so computer hostnames resolve from Kali.
        dc_ip = resolve_host(dc)
        set_ad_nameserver(dc_ip or dc)

        # —— 1. LDAP ——
        phase_banner("1/6", "Active Directory", f"Target DC: {dc}")
        conn = None
        with _PROGRESS:
            ldap_task = _PROGRESS.add_task("Binding to DC (LDAP → STARTTLS → LDAPS)…", total=1)
            try:
                conn = connect_ldap(creds, dc)
            except Exception as exc:
                console.print(f"[bold red]LDAP error:[/bold red] {exc}")
                raise SystemExit(1)
            _PROGRESS.advance(ldap_task)
        console.print(
            f"[green]✓[/green] LDAP bind successful via [bold]{ldap_client.last_bind_method}[/bold]"
        )
        with _PROGRESS:
            t_sub = _PROGRESS.add_task("Reading subnet objects…", total=None)
            subnets = fetch_subnets(conn, creds.domain_dn)
            _PROGRESS.update(t_sub, completed=1, total=1, description="Reading subnet objects…")

            t_pc = _PROGRESS.add_task("Reading computer objects…", total=None)
            computers = fetch_computers(conn, creds.domain_dn, creds.domain_dns)
            _PROGRESS.update(t_pc, completed=1, total=1, description="Reading computer objects…")
        conn.unbind()

        csv_export.export_subnets(results_dir, domain_file, subnets)
        print_metrics(
            "AD discovery",
            [
                ("Subnets", len(subnets)),
                ("Computers", len(computers)),
            ],
        )

    phase_banner("2/6", "Network discovery", "DNS resolution · ping · TCP/445")
    with _PROGRESS:
        task = _PROGRESS.add_task("Probing endpoints…", total=len(computers))

        def _on_progress(done: int, total: int) -> None:
            _PROGRESS.update(task, completed=done)

        computers = parallel_map(
            computers,
            lambda c: enrich_computer(c, opts),
            opts.max_workers,
            _on_progress,
        )

    csv_export.export_computers(results_dir, domain_file, computers)
    csv_export.export_computers_pingable(results_dir, domain_file, computers)
    csv_export.export_computers_open445(results_dir, domain_file, computers)

    pingable = sum(1 for c in computers if c.pingable)
    open445 = sum(1 for c in computers if c.port_445_open)
    open139 = sum(1 for c in computers if c.port_139_open)
    print_metrics(
        "Network summary",
        [
            ("Pingable", pingable),
            ("SMB 445 open", open445),
            ("SMB 139 only", open139),
        ],
    )

    targets = [c for c in computers if c.smb_open]

    # —— 3. SMB ——
    phase_banner(
        "3/6",
        "SMB shares",
        f"{len(targets)} hosts · permission checks",
    )
    all_shares: list[ShareRecord] = []

    def _scan_host(comp: ComputerRecord) -> tuple[ComputerRecord, list[ShareRecord]]:
        ip = comp.ip_address
        comp.auth_ok, comp.auth_status = authenticate_with_reason(ip, creds)
        comp.smb_reachable = comp.auth_ok
        if not comp.auth_ok:
            return comp, []
        ok_shares, shares = list_shares(ip, comp.computer_name, creds)
        if not ok_shares:
            return comp, []
        assessed: list[ShareRecord] = []
        for share in shares:
            level, null_r, guest_r, note = assess_share_access(
                ip, share.share_name, creds, opts.test_null_session
            )
            share.share_access = level
            share.null_session_read = null_r
            share.guest_read = guest_r
            share.excessive_identity = note

            # Decode the share-level ACL (needs privilege; fails gracefully).
            aces = get_share_acl(ip, share.share_name, creds)
            if aces:
                share.acl = aces
                everyone, auth_u, anon, high = summarize_excessive(aces)
                share.everyone_access = everyone
                share.authenticated_users_access = auth_u
                share.anonymous_access = anon
                share.is_high_risk = high
                if not note and (everyone or anon):
                    share.excessive_identity = (
                        f"Everyone:{everyone}" if everyone else f"Anonymous:{anon}"
                    )
            if share.null_session_read:
                share.is_high_risk = True
            assessed.append(share)
        return comp, assessed

    with _PROGRESS:
        task = _PROGRESS.add_task("Enumerating shares & permissions…", total=max(len(targets), 1))

        def _wrapped(c: ComputerRecord) -> tuple[ComputerRecord, list[ShareRecord]]:
            result = _scan_host(c)
            _PROGRESS.advance(task)
            return result

        scan_results = parallel_map(targets, _wrapped, min(opts.max_workers, 15))
        for comp, shares in scan_results:
            for c in computers:
                if c.computer_name == comp.computer_name:
                    c.auth_ok = comp.auth_ok
                    c.smb_reachable = comp.smb_reachable
                    break
            all_shares.extend(shares)

    csv_export.export_auth_results(results_dir, domain_file, computers)
    csv_export.export_shares_inventory(results_dir, domain_file, all_shares)
    csv_export.export_shares_privileges(results_dir, domain_file, all_shares, ShareAccessLevel.READ)
    csv_export.export_shares_privileges(results_dir, domain_file, all_shares, ShareAccessLevel.WRITE)
    csv_export.export_shares_acl(results_dir, domain_file, all_shares)
    csv_export.export_shares_high_risk(results_dir, domain_file, all_shares)

    auth_ok = sum(1 for c in targets if c.auth_ok)
    auth_fail = len(targets) - auth_ok
    readable = sum(1 for s in all_shares if s.share_access == ShareAccessLevel.READ)
    writable = sum(1 for s in all_shares if s.share_access == ShareAccessLevel.WRITE)
    print_metrics(
        "SMB summary",
        [
            ("Authenticated hosts", auth_ok),
            ("Auth failed/denied", auth_fail),
            ("Total shares", len(all_shares)),
            ("Readable", readable),
            ("Writable", writable),
        ],
    )
    if targets and auth_ok == 0:
        console.print(
            "[bold yellow]⚠ No host accepted the supplied credentials.[/bold yellow] "
            "[dim]Check username/password/domain, clock skew, or account lockout.[/dim]"
        )

    crawl_targets = [s for s in all_shares if should_crawl_share(s, opts)]
    phase_banner(
        "4/6",
        "File inventory",
        f"Depth {opts.crawl_depth} · {len(crawl_targets)} shares",
    )
    all_files: list[FileEntry] = []

    with _PROGRESS:
        task = _PROGRESS.add_task("Listing directories…", total=max(len(crawl_targets), 1))

        def _crawl(s: ShareRecord) -> list[FileEntry]:
            entries = crawl_share(s, creds, opts)
            _PROGRESS.advance(task)
            return entries

        file_batches = parallel_map(crawl_targets, _crawl, min(opts.max_workers, 10))
        for batch in file_batches:
            all_files.extend(batch)

    interesting = [f for f in all_files if not f.is_directory and is_interesting_file(f.relative_path)]
    csv_export.export_directory_listings(results_dir, domain_file, all_files, opts.crawl_depth)
    csv_export.export_interesting_files(results_dir, domain_file, interesting)

    # —— 5. Secret extraction ——
    phase_banner("5/6", "Secret extraction", f"{len(interesting)} candidate files")
    secrets_dir = os.path.join(results_dir, "Secrets")
    secrets: list = []
    if interesting:
        with _PROGRESS:
            stask = _PROGRESS.add_task("Downloading & scanning files…", total=1)
            secrets = extract_secrets(interesting, creds, opts, secrets_dir)
            _PROGRESS.advance(stask)
    csv_export.export_secrets(results_dir, domain_file, secrets)
    if secrets:
        print_metrics("Secrets", [("Findings", len(secrets))])

    phase_banner("6/6", "Reporting", "HTML summary & CSV exports")
    html_path = os.path.join(session.output_dir, f"Summary-Report-{domain_file}.html")
    with _PROGRESS:
        rpt = _PROGRESS.add_task("Building HTML report…", total=1)
        build_html_report(
            session, subnets, computers, all_shares, all_files, interesting, secrets, html_path
        )
        _PROGRESS.advance(rpt)

    stats = {
        "subnets": len(subnets),
        "computers": len(computers),
        "open445": open445,
        "authenticated": auth_ok,
        "shares": len(all_shares),
        "readable": readable,
        "writable": writable,
        "high_risk": sum(1 for s in all_shares if s.is_high_risk),
        "interesting": len(interesting),
        "secrets": len(secrets),
    }
    print_completion(session, html_path, stats)
    return html_path