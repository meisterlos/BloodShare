from __future__ import annotations

import argparse
import sys

from rich.prompt import Prompt

from bloodshare.models import Credentials, ScanOptions, ScanSession
from bloodshare.pipeline import run_scan
from bloodshare.ui import (
    ask_advanced_options,
    confirm_start,
    console,
    default_output_folder_name,
    load_targets,
    print_banner,
    print_session_summary,
    prompt_credentials,
    prompt_output_folder,
    prompt_targets,
    sanitize_folder_name,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bloodshare",
        description="BloodShare — enterprise SMB share assessment for Active Directory (Kali Linux).",
    )
    p.add_argument("--domain", help="Domain FQDN (e.g. test.local)")
    p.add_argument("--username", "-u", help="Domain username")
    p.add_argument("--password", "-p", help="Password (interactive prompt preferred)")
    p.add_argument(
        "--dc",
        help="Domain controller IPv4, hostname, or FQDN (optional; auto-discover if omitted)",
    )
    p.add_argument("--workers", type=int, default=25, help="Parallel workers (default: 25)")
    p.add_argument("--depth", type=int, default=5, help="Directory crawl depth (default: 5)")
    p.add_argument("--output", "-o", default=".", help="Parent directory for scan results")
    p.add_argument("--name", "-n", help="Results folder name (prompted in interactive mode)")
    p.add_argument("-y", "--yes", action="store_true", help="Start without confirmation prompt")
    p.add_argument(
        "--targets", "-T",
        help="File with one IP/hostname per line; scans these directly and skips AD discovery",
    )
    p.add_argument("--non-interactive", action="store_true", help="Exit if required fields are missing")
    return p


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)

    print_banner()

    folder_default = sanitize_folder_name(args.name or "") or default_output_folder_name()
    base_opts = ScanOptions(
        max_workers=args.workers,
        crawl_depth=args.depth,
        output_base=args.output,
        output_folder_name=folder_default,
    )

    if args.domain and args.username and (args.password or not args.non_interactive):
        password = args.password or Prompt.ask("[cyan]Password[/cyan]")
        domain_dns = args.domain.strip().lower()
        domain_label = domain_dns.split(".")[0]
        creds = Credentials(
            username=args.username.strip(),
            password=password,
            domain=domain_label,
            domain_dns=domain_dns,
            dc_host=(args.dc.strip() if args.dc else None),
        )
        opts = base_opts
        if args.name:
            opts.output_folder_name = sanitize_folder_name(args.name)
        if args.targets:
            import os

            path = os.path.expanduser(args.targets)
            targets = load_targets(path)
            if not targets:
                parser.error(f"--targets file has no valid entries: {path}")
            opts.targets_file = path
            opts.targets = targets
    elif args.non_interactive:
        parser.error("--domain, --username, and --password are required in non-interactive mode")
    else:
        creds = prompt_credentials()
        targets_file, targets = prompt_targets()
        folder_name, parent = prompt_output_folder(args.output)
        base_opts.output_base = parent
        base_opts.output_folder_name = folder_name
        base_opts.targets_file = targets_file
        base_opts.targets = targets
        opts = ask_advanced_options(base_opts)

    session = ScanSession(credentials=creds, options=opts)
    print_session_summary(session)

    if not args.yes and not confirm_start():
        console.print("[yellow]Scan cancelled.[/yellow]")
        return 0

    try:
        run_scan(session)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())