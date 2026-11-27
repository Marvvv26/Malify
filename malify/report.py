"""Report writers: console, JSON, JSONL (Sentinel-friendly) and HTML."""

from __future__ import annotations

import html
import json
from pathlib import Path

from malify import __version__
from malify.findings import Finding, utcnow

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow",
             "low": "cyan", "informational": "dim"}
SEV_COLOUR = {"critical": "#b00020", "high": "#e53935", "medium": "#f9a825",
              "low": "#1e88e5", "informational": "#757575"}


def print_findings(findings: list[Finding], console=None) -> None:
    from rich.console import Console
    from rich.table import Table

    console = console or Console()
    if not findings:
        console.print("[bold green]No threats or vulnerabilities found.[/]")
        return
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Detection", overflow="fold")
    table.add_column("Target", overflow="fold")
    for f in sorted(findings, key=lambda x: -x.rank):
        extra = ""
        if f.details.get("action"):
            extra = f" [{f.details['action']}]"
        table.add_row(f"[{SEV_STYLE.get(f.severity, '')}]{f.severity.upper()}[/]", f.category,
                      f.detection, f.target + extra)
    console.print(table)


def to_jsonl(findings: list[Finding], path: str | Path) -> Path:
    """One finding per line - the format the Logs Ingestion API / AMA custom logs expect."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        for f in findings:
            d = f.to_dict()
            d["TimeGenerated"] = d["timestamp"]
            d["details"] = json.dumps(d["details"])  # dynamic column in Log Analytics
            fh.write(json.dumps(d) + "\n")
    return path


def to_json(findings: list[Finding], path: str | Path, meta: dict | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"tool": "Malify", "version": __version__, "generated": utcnow(),
           "meta": meta or {}, "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def to_html(findings: list[Finding], path: str | Path, meta: dict | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    rows = []
    for f in sorted(findings, key=lambda x: -x.rank):
        extra = ""
        if f.category == "vulnerability":
            kev = f.details.get("kev") or []
            fixed = ", ".join(f.details.get("fixed_in") or []) or "-"
            cves = ", ".join(c for v in f.details.get("vulnerabilities", [])[:8] for c in v.get("cves", [])[:1])
            extra = f"<div class='sub'>Fixed in: {html.escape(fixed)} &middot; {html.escape(cves)}" + \
                    (f" &middot; <b>KEV: {len(kev)}</b>" if kev else "") + "</div>"
        elif f.sha256:
            extra = f"<div class='sub mono'>{f.sha256}</div>"
        cmd = f.details.get("command")
        if cmd:
            extra += f"<div class='sub mono'>{html.escape(cmd[:400])}</div>"
        rows.append(
            f"<tr><td><span class='sev' style='background:{SEV_COLOUR.get(f.severity)}'>{f.severity}</span></td>"
            f"<td>{html.escape(f.category)}</td><td>{html.escape(f.title)}<div class='sub'>{html.escape(f.detection)}</div></td>"
            f"<td class='mono'>{html.escape(f.target)}{extra}</td></tr>")
    summary = " ".join(
        f"<span class='pill' style='border-color:{SEV_COLOUR[s]}'>{s}: {counts.get(s, 0)}</span>"
        for s in ("critical", "high", "medium", "low", "informational"))
    meta_html = "".join(f"<div><b>{html.escape(str(k))}</b>: {html.escape(str(v))}</div>"
                        for k, v in (meta or {}).items())
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Malify report</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;margin:2rem;color:#1d1d1f;background:#fafafa}}
h1{{margin:0 0 .25rem}} .meta{{color:#555;font-size:.9rem;margin-bottom:1rem}}
table{{border-collapse:collapse;width:100%;background:#fff}} th,td{{padding:.5rem .6rem;border-bottom:1px solid #e5e5e5;vertical-align:top;text-align:left}}
th{{background:#f0f0f0}} .sev{{color:#fff;border-radius:4px;padding:2px 8px;font-size:.8rem;text-transform:uppercase}}
.sub{{color:#666;font-size:.8rem;margin-top:.2rem}} .mono{{font-family:Consolas,monospace;font-size:.85rem;word-break:break-all}}
.pill{{border:2px solid;border-radius:999px;padding:2px 10px;margin-right:6px;font-size:.85rem}}
</style></head><body>
<h1>Malify scan report</h1><div class="meta">Generated {utcnow()} &middot; Malify {__version__}{meta_html}</div>
<p>{summary}</p>
<table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Target</th></tr>{''.join(rows) or '<tr><td colspan=4>No findings</td></tr>'}</table>
</body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path
