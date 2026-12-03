"""Self-contained HTML report (inline CSS, no JavaScript)."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .. import __version__
from ..advisory import CATEGORY_ADVISORY
from ..models import Finding
from ..scoring import band

BAND_COLOR = {"migrate-first": "#b3261e", "high": "#e8590c", "medium": "#f08c00", "monitor": "#2b8a3e"}


def render_html(findings: list[Finding], target: str) -> str:
    rows = []
    for f in findings:
        b = band(f.priority)
        rows.append(
            f"<tr><td><span class='band' style='background:{BAND_COLOR[b]}'>{b}</span></td>"
            f"<td>{f.priority}</td>"
            f"<td><code>{html.escape(f.file_path)}:{f.line}</code></td>"
            f"<td>{html.escape(f.name)}<br><small>{html.escape(f.matched_text)}</small></td>"
            f"<td>{html.escape(f.algorithm)}</td>"
            f"<td>{html.escape(f.quantum_status)}</td>"
            f"<td>{html.escape(f.pqc_replacement)}</td>"
            f"<td><small>{html.escape('; '.join(f.rationale))}</small></td></tr>"
        )

    advisory_cards = "".join(
        f"<div class='card'><h3>{html.escape(cat)}</h3>"
        f"<p><strong>{html.escape(a['replacement'])}</strong> ({html.escape(a['standard'])})</p>"
        f"<p>{html.escape(a['note'])}</p></div>"
        for cat, a in CATEGORY_ADVISORY.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>LatticeWatch report - {html.escape(target)}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; color: #1a1a1a; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: 0.9rem; }}
th, td {{ border: 1px solid #ddd; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #f1f3f5; }}
.band {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 0.8rem; }}
.card {{ border: 1px solid #ddd; border-radius: 8px; padding: 0.8rem 1rem; margin: 0.5rem 0; }}
small {{ color: #555; }}
</style></head><body>
<h1>LatticeWatch - post-quantum crypto migration report</h1>
<p>Target: <code>{html.escape(target)}</code> &middot; {len(findings)} findings &middot;
generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} &middot; LatticeWatch v{__version__}</p>
<h2>Migration guidance</h2>
{advisory_cards}
<h2>Findings</h2>
<table><thead><tr><th>Band</th><th>Priority</th><th>Location</th><th>Finding</th>
<th>Algorithm</th><th>Quantum status</th><th>Migration target</th><th>Why this priority</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""
