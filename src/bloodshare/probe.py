from __future__ import annotations

import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, TypeVar

from bloodshare.dns_util import resolve_host
from bloodshare.models import ComputerRecord, ScanOptions
from bloodshare.smb import register_smb_port

T = TypeVar("T")


def parallel_map(
    items: Iterable[T],
    func: Callable[[T], T],
    max_workers: int,
    on_progress: Callable[[int, int], None] | None = None,
) -> List[T]:
    items_list = list(items)
    total = len(items_list)
    if total == 0:
        return []
    results: List[T] = []
    done = 0
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(func, item): item for item in items_list}
        for fut in as_completed(futures):
            results.append(fut.result())
            done += 1
            if on_progress:
                on_progress(done, total)
    return results


def ping_host(ip: str, timeout_sec: float) -> bool:
    if not ip:
        return False
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(timeout_sec))), ip],
            capture_output=True,
            timeout=timeout_sec + 2,
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def port_open(ip: str, port: int, timeout_sec: float) -> bool:
    if not ip:
        return False
    try:
        with socket.create_connection((ip, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def enrich_computer(comp: ComputerRecord, options: ScanOptions) -> ComputerRecord:
    ip = resolve_host(comp.dns_hostname or comp.computer_name)
    comp.ip_address = ip
    if not ip:
        return comp
    comp.pingable = ping_host(ip, options.ping_timeout_sec)
    comp.port_445_open = port_open(ip, 445, options.smb_port_timeout_sec)
    # Only probe the legacy NetBIOS port (139) when direct SMB (445) is blocked.
    if not comp.port_445_open:
        comp.port_139_open = port_open(ip, 139, options.smb_port_timeout_sec)
    comp.smb_port = 445 if comp.port_445_open else (139 if comp.port_139_open else 445)
    if comp.smb_open:
        register_smb_port(ip, comp.smb_port)
    return comp