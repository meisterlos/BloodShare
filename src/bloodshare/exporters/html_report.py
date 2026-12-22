from __future__ import annotations

import base64
import html
import json
import os
from datetime import datetime
from typing import List

from bloodshare import PRODUCT_NAME, PRODUCT_TAGLINE, __version__
from bloodshare.models import (
    ComputerRecord,
    FileEntry,
    ScanSession,
    SecretFinding,
    ShareAccessLevel,
    ShareRecord,
    SubnetRecord,
)

_ASSET_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets")


def _esc(value: str) -> str:
    return html.escape(value or "")


def _logo_data_uri() -> str:
    """Return the BloodShare logo as a base64 data URI, or '' if unavailable."""
    path = os.path.join(_ASSET_DIR, "logo.png")
    try:
        with open(path, "rb") as fh:
            encoded = base64.b64encode(fh.read()).decode("ascii")
        return f"data:image/png;base64,{encoded}"
    except OSError:
        return ""


def build_html_report(
    session: ScanSession,
    subnets: List[SubnetRecord],
    computers: List[ComputerRecord],
    shares: List[ShareRecord],
    files: List[FileEntry],
    interesting: List[FileEntry],
    secrets: List[SecretFinding],
    output_path: str,
) -> str:
    domain = session.credentials.domain_dns
    readable = [s for s in shares if s.share_access == ShareAccessLevel.READ]
    writable = [s for s in shares if s.share_access == ShareAccessLevel.WRITE]
    open445 = [c for c in computers if c.port_445_open or c.port_139_open]
    auth_hosts = [c for c in open445 if c.auth_ok]
    null_exposed = [s for s in shares if s.null_session_read]
    high_risk = [s for s in shares if s.is_high_risk]

    share_rows = []
    for s in shares:
        if s.share_access == ShareAccessLevel.NONE and not s.is_high_risk:
            continue
        share_rows.append(
            {
                "host": s.computer_name,
                "ip": s.ip_address,
                "share": s.share_name,
                "access": s.share_access.value,
                "path": s.share_path,
                "null": s.null_session_read,
                "everyone": s.everyone_access,
                "authusers": s.authenticated_users_access,
                "anon": s.anonymous_access,
                "high": s.is_high_risk,
                "note": s.excessive_identity,
            }
        )

    computer_rows = [
        {
            "host": c.computer_name,
            "ip": c.ip_address,
            "os": c.operating_system,
            "ping": c.pingable,
            "smb": c.smb_open,
            "smbport": (str(c.smb_port) if c.smb_open else "—"),
            "auth": c.auth_ok,
            "status": c.auth_status,
        }
        for c in computers
        if c.smb_open or c.ip_address
    ]

    subnet_rows = [
        {"site": s.site, "subnet": s.subnet, "desc": s.description} for s in subnets
    ]

    secret_rows = [
        {
            "host": f.computer_name,
            "share": f.share_name,
            "path": f.file_path,
            "rule": f.rule,
            "match": f.match,
            "line": f.line_no,
        }
        for f in secrets
    ]

    stats = {
        "subnets": len(subnets),
        "computers": len(computers),
        "open445": len(open445),
        "auth": len(auth_hosts),
        "shares": len([s for s in shares if s.share_access != ShareAccessLevel.NONE]),
        "readable": len(readable),
        "writable": len(writable),
        "high_risk": len(high_risk),
        "null_exposed": len(null_exposed),
        "interesting": len(interesting),
        "secrets": len(secrets),
    }

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logo_uri = _logo_data_uri()
    logo_img = f'<img class="brand-logo" src="{logo_uri}" alt="{PRODUCT_NAME} logo">' if logo_uri else ""

    payload = {
        "shares": share_rows,
        "computers": computer_rows,
        "subnets": subnet_rows,
        "secrets": secret_rows,
    }

    interesting_html = ""
    for f in interesting[:3000]:
        interesting_html += (
            f"<tr><td>{_esc(f.computer_name)}</td><td>{_esc(f.share_name)}</td>"
            f"<td><code>{_esc(f.relative_path)}</code></td><td>{f.size}</td></tr>"
        )

    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{PRODUCT_NAME} — {_esc(domain)}</title>
  <style>
    :root {{
      --navy:#0f2a43; --blue:#1a4d7a; --accent:#c62020; --bg:#f4f7fb; --card:#fff;
      --text:#1e293b; --muted:#64748b; --danger:#b42318; --warn:#b54708; --ok:#027a48;
    }}
    *{{box-sizing:border-box;}}
    body{{margin:0;font-family:"Segoe UI",system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);}}
    header{{background:#fff;color:var(--text);padding:18px 40px;border-bottom:3px solid var(--accent);box-shadow:0 2px 10px rgba(15,42,67,.06);display:flex;align-items:center;justify-content:space-between;gap:22px;}}
    .brand-logo{{height:84px;width:auto;object-fit:contain;flex:0 0 auto;margin-left:auto;}}
    .brand-text h1{{margin:0;font-size:1.7rem;font-weight:700;letter-spacing:.3px;color:var(--navy);}}
    .brand-text .product{{color:var(--accent);}}
    .brand-text .tagline{{margin:3px 0 0;font-size:.78rem;text-transform:uppercase;letter-spacing:.14em;color:var(--muted);font-weight:600;}}
    header p{{margin:6px 0 0;font-size:.88rem;color:var(--muted);}}
    header p strong{{color:var(--text);}}
    main{{max-width:1400px;margin:0 auto;padding:24px 32px 48px;}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:24px;}}
    .stat{{background:var(--card);border-radius:10px;padding:16px 18px;box-shadow:0 1px 3px rgba(15,42,67,.08);border-left:4px solid var(--accent);}}
    .stat.risk{{border-left-color:var(--danger);}}
    .stat .label{{font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);}}
    .stat .value{{font-size:1.7rem;font-weight:700;margin-top:4px;color:var(--navy);}}
    .stat.risk .value{{color:var(--danger);}}
    .tabs{{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:0;border-bottom:2px solid #e2e8f0;}}
    .tab{{padding:10px 18px;cursor:pointer;border:none;background:none;font-size:14px;font-weight:600;color:var(--muted);border-bottom:3px solid transparent;margin-bottom:-2px;}}
    .tab.active{{color:var(--accent);border-bottom-color:var(--accent);}}
    section{{background:var(--card);border-radius:0 0 10px 10px;padding:20px 24px;margin-bottom:20px;box-shadow:0 1px 3px rgba(15,42,67,.06);}}
    .panel{{display:none;}} .panel.active{{display:block;}}
    .toolbar{{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px;}}
    input[type=search]{{flex:1;min-width:220px;padding:10px 14px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;}}
    table{{width:100%;border-collapse:collapse;font-size:13px;}}
    th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid #e2e8f0;vertical-align:top;}}
    th{{background:#f8fafc;font-weight:600;color:var(--navy);position:sticky;top:0;cursor:pointer;}}
    .table-wrap{{max-height:520px;overflow:auto;border:1px solid #e2e8f0;border-radius:8px;}}
    .badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;}}
    .badge-read{{background:#e0f2fe;color:#0369a1;}}
    .badge-write{{background:#fef3c7;color:var(--warn);}}
    .badge-null{{background:#fee4e2;color:var(--danger);}}
    .badge-ok{{background:#dcfce7;color:var(--ok);}}
    .badge-no{{background:#f1f5f9;color:var(--muted);}}
    .badge-high{{background:#fee4e2;color:var(--danger);}}
    .badge-rule{{background:#e0e7ff;color:#3730a3;text-transform:lowercase;}}
    code{{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:12px;}}
    /* Secrets panel */
    #secretTable td{{vertical-align:middle;}}
    .secret-value{{display:inline-flex;align-items:center;gap:8px;background:#fff5f5;border:1px solid #fecaca;border-radius:6px;
      padding:4px 8px;font-family:"JetBrains Mono",Consolas,monospace;font-size:12.5px;color:#991b1b;font-weight:600;max-width:420px;overflow-wrap:anywhere;}}
    .copy-btn{{cursor:pointer;border:none;background:#991b1b;color:#fff;border-radius:4px;font-size:10px;padding:2px 7px;flex:0 0 auto;}}
    .copy-btn:hover{{background:#b42318;}}
    .copy-btn.copied{{background:var(--ok);}}
    .secrets-note{{background:#fffbeb;border-left:4px solid var(--warn);padding:10px 14px;border-radius:6px;margin-bottom:14px;font-size:13px;color:#78350f;}}
    footer{{text-align:center;padding:24px;color:var(--muted);font-size:12px;}}
  </style>
</head>
<body>
  <header>
    <div class="brand-text">
      <h1><span class="product">{PRODUCT_NAME}</span> — Executive Summary</h1>
      <p class="tagline">{PRODUCT_TAGLINE}</p>
      <p>Domain: <strong>{_esc(domain)}</strong> · Generated: {generated} · Session: {_esc(os.path.basename(session.output_dir))}</p>
    </div>
    {logo_img}
  </header>
  <main>
    <div class="grid">
      <div class="stat"><div class="label">AD Subnets</div><div class="value">{stats['subnets']}</div></div>
      <div class="stat"><div class="label">Computers</div><div class="value">{stats['computers']}</div></div>
      <div class="stat"><div class="label">SMB Reachable</div><div class="value">{stats['open445']}</div></div>
      <div class="stat"><div class="label">Authenticated</div><div class="value">{stats['auth']}</div></div>
      <div class="stat"><div class="label">Shares</div><div class="value">{stats['shares']}</div></div>
      <div class="stat"><div class="label">Readable</div><div class="value">{stats['readable']}</div></div>
      <div class="stat"><div class="label">Writable</div><div class="value">{stats['writable']}</div></div>
      <div class="stat risk"><div class="label">High Risk</div><div class="value">{stats['high_risk']}</div></div>
      <div class="stat risk"><div class="label">Null/Anon</div><div class="value">{stats['null_exposed']}</div></div>
      <div class="stat risk"><div class="label">Secrets</div><div class="value">{stats['secrets']}</div></div>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="shares">Shares &amp; Permissions</button>
      <button class="tab" data-tab="computers">Hosts &amp; Auth</button>
      <button class="tab" data-tab="subnets">Subnets</button>
      <button class="tab" data-tab="secrets">Secrets</button>
      <button class="tab" data-tab="files">Interesting Files</button>
    </div>

    <section class="panel active" id="panel-shares">
      <div class="toolbar"><input type="search" id="shareFilter" placeholder="Filter host, IP, share, access, identity…"></div>
      <div class="table-wrap"><table id="shareTable"><thead><tr>
        <th>Computer</th><th>IP</th><th>Share</th><th>Access</th><th>Everyone</th><th>Auth. Users</th><th>Anonymous</th><th>Risk</th><th>UNC Path</th>
      </tr></thead><tbody></tbody></table></div>
    </section>

    <section class="panel" id="panel-computers">
      <div class="toolbar"><input type="search" id="compFilter" placeholder="Filter host, IP, OS, status…"></div>
      <div class="table-wrap"><table id="compTable"><thead><tr>
        <th>Computer</th><th>IP</th><th>OS</th><th>Ping</th><th>SMB Port</th><th>Auth</th><th>Status</th>
      </tr></thead><tbody></tbody></table></div>
    </section>

    <section class="panel" id="panel-subnets">
      <div class="table-wrap"><table id="subnetTable"><thead><tr>
        <th>Site</th><th>Subnet</th><th>Description</th>
      </tr></thead><tbody></tbody></table></div>
    </section>

    <section class="panel" id="panel-secrets">
      <div class="secrets-note"><strong>⚠ Sensitive data in cleartext.</strong> The values below are recovered secrets shown unmasked. Handle this report accordingly.</div>
      <div class="toolbar"><input type="search" id="secretFilter" placeholder="Filter host, share, rule, path, value…"></div>
      <div class="table-wrap"><table id="secretTable"><thead><tr>
        <th>Computer</th><th>Share</th><th>File</th><th>Rule</th><th>Secret value</th><th>Line</th>
      </tr></thead><tbody></tbody></table></div>
    </section>

    <section class="panel" id="panel-files">
      <div class="table-wrap"><table><thead><tr>
        <th>Computer</th><th>Share</th><th>Path</th><th>Size</th>
      </tr></thead><tbody>{interesting_html}</tbody></table></div>
    </section>
  </main>
  <footer>{PRODUCT_NAME} v{__version__} — Authorized security assessment only. Full CSV exports are in the Results/ folder.</footer>
  <script>
    const DATA = {json.dumps(payload)};
    function badge(ok, yes, no){{return ok?`<span class="badge badge-ok">${{yes}}</span>`:`<span class="badge badge-no">${{no}}</span>`;}}
    function accessBadge(a,n,h){{
      if(n) return '<span class="badge badge-null">Null/Anon</span>';
      if(a==='Write') return '<span class="badge badge-write">Write</span>';
      if(a==='Read') return '<span class="badge badge-read">Read</span>';
      return '<span class="badge badge-no">None</span>';
    }}
    function fill(id, data, rowFn){{
      const tb=document.querySelector(`#${{id}} tbody`); tb.innerHTML='';
      data.forEach(r=>{{const tr=document.createElement('tr'); tr.innerHTML=rowFn(r); tb.appendChild(tr);}});
    }}
    function displayedAccess(r){{
      if(r.null) return 'Null/Anon';
      if(r.access==='Write') return 'Write';
      if(r.access==='Read') return 'Read';
      return 'None';
    }}
    function renderShares(q){{
      q=(q||'').toLowerCase().trim();
      const rows=DATA.shares.filter(r=>{{
        if(!q) return true;
        const hay=[
          r.host,r.ip,r.share,r.access,displayedAccess(r),r.path,
          r.everyone,r.authusers,r.anon,r.note,
          r.null?'null anon anonymous null/anon':'',
          r.high?'high high-risk':'',
        ].join(' ').toLowerCase();
        return hay.includes(q);
      }});
      fill('shareTable',rows,r=>`<td>${{r.host}}</td><td>${{r.ip}}</td><td>${{r.share}}</td>`
        +`<td>${{accessBadge(r.access,r.null,r.high)}}</td><td>${{r.everyone||''}}</td><td>${{r.authusers||''}}</td><td>${{r.anon||''}}</td>`
        +`<td>${{r.high?'<span class="badge badge-high">HIGH</span>':''}}</td><td><code>${{r.path}}</code></td>`);
    }}
    function renderComputers(q){{
      q=(q||'').toLowerCase();
      const rows=DATA.computers.filter(r=>!q||[r.host,r.ip,r.os,r.status].join(' ').toLowerCase().includes(q));
      fill('compTable',rows,r=>`<td>${{r.host}}</td><td>${{r.ip||''}}</td><td>${{r.os||''}}</td>`
        +`<td>${{badge(r.ping,'Yes','No')}}</td><td>${{r.smb?('<span class="badge badge-ok">'+r.smbport+'</span>'):'<span class="badge badge-no">—</span>'}}</td>`
        +`<td>${{badge(r.auth,'Yes','No')}}</td><td>${{r.status||''}}</td>`);
    }}
    function esc(s){{const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}}
    function renderSecrets(q){{
      q=(q||'').toLowerCase();
      const rows=DATA.secrets.filter(r=>!q||[r.host,r.share,r.path,r.rule,r.match].join(' ').toLowerCase().includes(q));
      fill('secretTable',rows,r=>`<td>${{esc(r.host)}}</td><td>${{esc(r.share)}}</td><td><code>${{esc(r.path)}}</code></td>`
        +`<td><span class="badge badge-rule">${{esc(r.rule)}}</span></td>`
        +`<td><span class="secret-value"><span class="secret-text">${{esc(r.match)}}</span>`
        +`<button class="copy-btn" data-secret="${{esc(r.match)}}">copy</button></span></td>`
        +`<td>${{esc(r.line)}}</td>`);
      document.querySelectorAll('#secretTable .copy-btn').forEach(b=>b.addEventListener('click',()=>{{
        navigator.clipboard&&navigator.clipboard.writeText(b.dataset.secret);
        b.textContent='copied';b.classList.add('copied');
        setTimeout(()=>{{b.textContent='copy';b.classList.remove('copied');}},1200);
      }}));
    }}
    fill('subnetTable',DATA.subnets,r=>`<td>${{r.site||''}}</td><td>${{r.subnet}}</td><td>${{r.desc||''}}</td>`);
    renderShares(''); renderComputers(''); renderSecrets('');
    document.getElementById('shareFilter').addEventListener('input',e=>renderShares(e.target.value));
    document.getElementById('compFilter').addEventListener('input',e=>renderComputers(e.target.value));
    document.getElementById('secretFilter').addEventListener('input',e=>renderSecrets(e.target.value));
    function activateTab(name){{
      const tab=document.querySelector('.tab[data-tab="'+name+'"]');
      if(!tab) return;
      document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(x=>x.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById('panel-'+name).classList.add('active');
    }}
    document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>{{
      activateTab(t.dataset.tab);
      history.replaceState(null,'','#'+t.dataset.tab);
    }}));
    if(location.hash){{activateTab(location.hash.slice(1));}}
  </script>
</body>
</html>
"""

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return output_path