"""Download a bounded set of interesting files and scan them for secrets.

Keeps a copy of matching files under Results/Secrets/<host>/... so findings can
be reviewed, mirroring the PowerHuntShares "Extracted-Secrets" output.
"""
from __future__ import annotations

import io
import os
import re
from typing import List, Tuple

from bloodshare.models import Credentials, FileEntry, ScanOptions, SecretFinding
from bloodshare.smb import _connect

# (rule name, compiled pattern). Patterns are intentionally conservative.
_RULES: List[Tuple[str, "re.Pattern[str]"]] = [
    ("connectionString", re.compile(r"(?i)connectionstring\s*=\s*[\"']?([^\"'\r\n]{6,200})")),
    ("password", re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*[\"']?([^\"'\s<>]{3,120})")),
    ("sql_password", re.compile(r"(?i)(user id|uid)=[^;]+;\s*password=([^;\"'\r\n]{3,120})")),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA|OPENSSH|EC|DSA|PRIVATE) KEY-----")),
    ("api_key", re.compile(r"(?i)\b(api[_-]?key|secret|token)\s*[:=]\s*[\"']?([A-Za-z0-9/\+_\-]{16,})")),
    ("smb_cpassword", re.compile(r"(?i)cpassword\s*=\s*[\"']([A-Za-z0-9/\+=]{8,})")),
]

_MAX_BYTES = 512 * 1024  # don't pull more than 512 KB per file


_MAX_SECRET_LEN = 200


def _clean_secret(value: str) -> str:
    """Return the matched secret in cleartext, trimmed and length-capped."""
    value = value.strip().strip("\"';")
    if len(value) > _MAX_SECRET_LEN:
        value = value[:_MAX_SECRET_LEN] + "…"
    return value


def _download(smb, share: str, path: str) -> bytes:
    buf = io.BytesIO()
    smb.getFile(share, path.replace("/", "\\"), buf.write)
    data = buf.getvalue()
    return data[:_MAX_BYTES]


def _scan_bytes(data: bytes) -> List[Tuple[str, str, int]]:
    findings: List[Tuple[str, str, int]] = []
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return findings
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 1000:
            line = line[:1000]
        for rule, pat in _RULES:
            m = pat.search(line)
            if m:
                groups = [g for g in m.groups() if g]
                secret = groups[-1] if groups else m.group(0)
                findings.append((rule, _clean_secret(secret), lineno))
    return findings


def extract_secrets(
    files: List[FileEntry],
    creds: Credentials,
    options: ScanOptions,
    secrets_dir: str,
) -> List[SecretFinding]:
    """Scan interesting files for secrets; save matching files under secrets_dir."""
    results: List[SecretFinding] = []
    # Group by host to reuse a single SMB connection per host.
    by_host: dict[str, List[FileEntry]] = {}
    for f in files:
        by_host.setdefault(f.ip_address, []).append(f)

    for ip, host_files in by_host.items():
        if not ip:
            continue
        smb = _connect(ip, creds=creds)
        if not smb:
            continue
        try:
            for f in host_files:
                try:
                    data = _download(smb, f.share_name, f.relative_path)
                except Exception:
                    continue
                hits = _scan_bytes(data)
                if not hits:
                    continue
                dest = os.path.join(
                    secrets_dir,
                    f.computer_name,
                    f.share_name,
                    f.relative_path.replace("\\", "/").lstrip("/"),
                )
                try:
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as out:
                        out.write(data)
                except Exception:
                    pass
                for rule, redacted, lineno in hits:
                    results.append(
                        SecretFinding(
                            computer_name=f.computer_name,
                            ip_address=ip,
                            share_name=f.share_name,
                            file_path=f.relative_path,
                            rule=rule,
                            match=redacted,
                            line_no=lineno,
                        )
                    )
        finally:
            try:
                smb.logoff()
            except Exception:
                pass
    return results