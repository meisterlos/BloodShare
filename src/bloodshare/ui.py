from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Optional

from rich import box
from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from bloodshare import OUTPUT_FOLDER_PREFIX, PRODUCT_NAME, PRODUCT_TAGLINE, __version__
from bloodshare.models import Credentials, ScanOptions, ScanSession

console = Console()
_PANEL_WIDTH = 70


def _panel_width() -> int:
    w = console.size.width
    if w < 60:
        return max(50, w - 2)
    return min(_PANEL_WIDTH, w - 4)


def print_banner() -> None:
    logo = Text()
    logo.append("  ▄▄▄  ", style="bold red")
    logo.append(PRODUCT_NAME.upper() + "\n", style="bold white")
    logo.append("  ███  ", style="bold red")
    logo.append(PRODUCT_TAGLINE + "\n", style="dim")
    logo.append("\n")
    logo.append(f"  v{__version__}", style="dim italic")
    logo.append("  │  ", style="dim")
    logo.append("Kali Linux", style="dim italic")

    console.print(
        Panel(
            Align.center(logo),
            border_style="bright_blue",
            box=box.ROUNDED,
            width=_panel_width(),
            padding=(0, 1),
        )
    )
    console.print(
        "[dim]Authorized use only. Credentials are kept in memory for this session.[/dim]\n"
    )


def _valid_fqdn(value: str) -> bool:
    return bool(re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", value.lower()))


def prompt_credentials() -> Credentials:
    console.print(Rule("[bold]Authentication[/bold]", style="blue", align="center"))

    while True:
        domain_dns = Prompt.ask(
            "[cyan]Domain (FQDN)[/cyan]",
            default="corp.local",
        ).strip().lower()
        if _valid_fqdn(domain_dns):
            break
        console.print("[red]Invalid domain. Example: test.local[/red]")

    while True:
        username = Prompt.ask(
            "[cyan]Username[/cyan]",
            default="",
        ).strip()
        if username:
            break
        console.print("[red]Username cannot be empty.[/red]")

    password = Prompt.ask("[cyan]Password[/cyan]")

    dc_raw = Prompt.ask(
        "[cyan]DC IP or hostname[/cyan] [dim](Enter = auto-discover)[/dim]",
        default="",
    ).strip()
    dc_host: Optional[str] = dc_raw or None

    domain_label = domain_dns.split(".")[0]
    return Credentials(
        username=username,
        password=password,
        domain=domain_label,
        domain_dns=domain_dns,
        dc_host=dc_host,
    )


def prompt_options(default: ScanOptions) -> ScanOptions:
    console.print(Rule("[bold]Performance[/bold]", style="blue", align="center"))
    workers = Prompt.ask("[cyan]Parallel workers[/cyan]", default=str(default.max_workers))
    depth = Prompt.ask("[cyan]Directory crawl depth[/cyan]", default=str(default.crawl_depth))
    try:
        return ScanOptions(
            max_workers=max(1, min(64, int(workers))),
            crawl_depth=max(1, min(10, int(depth))),
            output_base=default.output_base,
            output_folder_name=default.output_folder_name,
            targets_file=default.targets_file,
            targets=default.targets,
        )
    except ValueError:
        console.print("[yellow]Using default performance values.[/yellow]")
        return default


def load_targets(path: str) -> list[str]:
    """Read a target list file: one IP or hostname per line, '#' comments ok."""
    targets: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                entry = line.strip()
                if not entry or entry.startswith("#"):
                    continue
                # Allow 'ip,comment' or whitespace-separated extras.
                entry = entry.replace(",", " ").split()[0]
                if entry:
                    targets.append(entry)
    except OSError:
        return []
    # De-duplicate while preserving order.
    seen = set()
    unique = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            unique.append(t)
    return unique


def prompt_targets() -> tuple[str, list[str]]:
    """Ask for an optional target list file. Returns (path, targets)."""
    console.print(Rule("[bold]Targets[/bold]", style="blue", align="center"))
    console.print(
        "[dim]Optional: provide a file with one IP/hostname per line to scan those "
        "hosts directly and skip AD device discovery.\n"
        "Leave empty to auto-discover computers from the domain controller.[/dim]"
    )
    while True:
        path = Prompt.ask(
            "[cyan]Target list file[/cyan] [dim](Enter = discover from DC)[/dim]",
            default="",
        ).strip()
        if not path:
            return "", []
        expanded = os.path.expanduser(path)
        if not os.path.isfile(expanded):
            console.print(f"[red]File not found:[/red] {expanded}")
            continue
        targets = load_targets(expanded)
        if not targets:
            console.print("[yellow]No valid entries found in that file.[/yellow]")
            if not Confirm.ask("Try another file?", default=True):
                return "", []
            continue
        console.print(f"[green]✓[/green] Loaded [bold]{len(targets)}[/bold] targets from {expanded}\n")
        return expanded, targets


def default_output_folder_name() -> str:
    return datetime.now().strftime(f"{OUTPUT_FOLDER_PREFIX}-%m%d%Y%H%M%S")


def sanitize_folder_name(name: str) -> str:
    cleaned = name.strip().strip("/\\")
    cleaned = re.sub(r"[^\w.\-]+", "_", cleaned, flags=re.UNICODE)
    cleaned = cleaned.strip("._")
    return cleaned[:120]


def prompt_output_folder(base_dir: str) -> tuple[str, str]:
    """Return (folder_name, absolute_parent_dir). Results go under parent/name/."""
    console.print(Rule("[bold]Output[/bold]", style="blue", align="center"))
    suggested = default_output_folder_name()
    parent = os.path.abspath(base_dir or ".")

    while True:
        folder = Prompt.ask(
            "[cyan]Results folder name[/cyan]",
            default=suggested,
        ).strip()
        safe = sanitize_folder_name(folder)
        if not safe:
            console.print("[red]Enter a valid folder name (e.g. Customer-Audit-2026).[/red]")
            continue
        dest = os.path.join(parent, safe)
        if os.path.exists(dest) and os.listdir(dest):
            if not Confirm.ask(
                f"[yellow]'{safe}' already exists and is not empty. Continue writing into it?[/yellow]",
                default=False,
            ):
                continue
        full = os.path.join(parent, safe)
        console.print(f"[dim]Output path: {full}[/dim]\n")
        return safe, parent


def ask_advanced_options(default: ScanOptions) -> ScanOptions:
    if Confirm.ask("[cyan]Change advanced performance settings?[/cyan]", default=False):
        return prompt_options(default)
    return default


def mask_user(username: str) -> str:
    if "\\" in username:
        dom, user = username.split("\\", 1)
        return f"{dom}\\{user[:2]}***" if len(user) > 2 else f"{dom}\\{user}"
    if "@" in username:
        user, dom = username.split("@", 1)
        return f"{user[:2]}***@{dom}" if len(user) > 2 else username
    return f"{username[:2]}***" if len(username) > 2 else username


def print_session_summary(session: ScanSession) -> None:
    creds = session.credentials
    opts = session.options

    table = Table(
        show_header=False,
        box=box.SIMPLE,
        padding=(0, 1),
        width=_panel_width() - 4,
    )
    table.add_column("Field", style="dim", no_wrap=True)
    table.add_column("Value", style="white")

    table.add_row("Domain", creds.domain_dns)
    table.add_row("Username", mask_user(creds.username))
    table.add_row(
        "DC",
        creds.dc_host or "[dim]auto-discover via DNS[/dim]",
    )
    if opts.targets:
        table.add_row("Discovery", f"[yellow]Target list[/yellow] ({len(opts.targets)} hosts)")
    else:
        table.add_row("Discovery", "AD computer objects (auto)")
    table.add_row("Parallel workers", str(opts.max_workers))
    table.add_row("Crawl depth", str(opts.crawl_depth))
    out_label = opts.output_folder_name or default_output_folder_name()
    out_path = os.path.join(os.path.abspath(opts.output_base), out_label)
    table.add_row("Results folder", f"{out_label}")
    table.add_row("Full path", out_path)

    console.print(
        Panel(
            table,
            title="[bold]Session summary[/bold]",
            border_style="green",
            box=box.ROUNDED,
            width=_panel_width(),
        )
    )
    console.print()


def confirm_start() -> bool:
    return Confirm.ask("[bold green]Start scan?[/bold green]", default=True)


def phase_banner(step: str, title: str, detail: str = "") -> None:
    body = Text()
    body.append(f"{step}  ", style="bold cyan")
    body.append(title, style="bold white")
    if detail:
        body.append(f"\n     {detail}", style="dim")
    console.print()
    console.print(
        Panel(
            body,
            border_style="blue",
            box=box.MINIMAL,
            width=_panel_width(),
            padding=(0, 1),
        )
    )


def print_metrics(title: str, rows: list[tuple[str, str | int]]) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(justify="right", style="dim")
    grid.add_column(justify="left", style="bold cyan")
    for label, value in rows:
        grid.add_row(label, str(value))
    console.print(Panel(grid, title=title, border_style="dim", box=box.ROUNDED, width=_panel_width()))


def print_completion(session: ScanSession, html_path: str, stats: dict[str, int]) -> None:
    console.print()
    console.print(Rule("[bold green]Complete[/bold green]", style="green", align="center"))

    table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", width=_panel_width())
    table.add_column("Metric", style="dim")
    table.add_column("Count", justify="right", style="bold white")
    for key, label in (
        ("subnets", "AD subnets"),
        ("computers", "Computers"),
        ("open445", "SMB 445 open"),
        ("authenticated", "Authenticated hosts"),
        ("shares", "Shares"),
        ("readable", "Readable"),
        ("writable", "Writable"),
        ("high_risk", "High-risk shares"),
        ("interesting", "Interesting files"),
        ("secrets", "Secret findings"),
    ):
        table.add_row(label, str(stats.get(key, 0)))

    console.print(table)
    console.print()
    console.print(f"[bold]Results:[/bold]  [link file://{session.output_dir}]{session.output_dir}[/link]")
    console.print(f"[bold]HTML report:[/bold] [link file://{html_path}]{html_path}[/link]")
    console.print()