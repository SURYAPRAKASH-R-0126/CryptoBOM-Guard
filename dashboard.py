import argparse
import html
import json
import pathlib
from collections import Counter

from suggest import get_fix, prop_map

BLOCKED = {"md5", "sha1", "des", "3des", "blowfish", "rc4", "aes-ecb", "sslv2", "sslv3", "tlsv1.0", "tlsv1.1"}


def _build_bar_svg(counts: Counter) -> str:
    if not counts:
        return ""
    palette = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#2563eb",
    }
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    max_val = max(counts.values()) or 1
    bars = []
    y = 12
    for sev in order:
        val = counts.get(sev, 0)
        width = int((val / max_val) * 320)
        color = palette[sev]
        bars.append(
            f'<text x="0" y="{y + 15}" font-size="13" font-weight="600" fill="#334155">{sev}</text>'
            f'<rect x="90" y="{y}" width="320" height="20" rx="4" fill="#e2e8f0"/>'
            f'<rect x="90" y="{y}" width="{width}" height="20" rx="4" fill="{color}"/>'
            f'<text x="422" y="{y + 15}" font-size="13" font-weight="700" fill="#0f172a">{val}</text>'
        )
        y += 32
    return (
        f'<svg viewBox="0 0 460 {y}" width="100%" style="max-width:460px;display:block">'
        + "".join(bars)
        + "</svg>"
    )


def generate_dashboard(cbom_path: pathlib.Path, out_path: pathlib.Path) -> None:
    with open(cbom_path, "r", encoding="utf-8") as fh:
        bom = json.load(fh)

    items = list(bom.get("components", []))
    items.sort(key=lambda c: int(prop_map(c).get("cryptobom:riskScore", "0")), reverse=True)

    total = len(items)
    quantum_count = 0
    blocked_count = 0
    score_sum = 0
    sev_counts: Counter = Counter()
    rows_html: list[str] = []

    for c in items:
        props = prop_map(c)
        name_raw = c.get("name", "unknown")
        name_lower = name_raw.lower()
        name = html.escape(name_raw.upper())
        place = c.get("evidence", {}).get("occurrences", [{}])[0]
        location = html.escape(str(place.get("location", "unknown")))
        line = int(place.get("line", 0))
        line_str = str(line) if line else "—"
        score = int(props.get("cryptobom:riskScore", "0"))
        severity = props.get("cryptobom:severity", "LOW")
        is_quantum = props.get("cryptobom:quantumVulnerable") == "true"
        source = props.get("cryptobom:source", "sast")
        is_blocked = name_lower in BLOCKED
        note = html.escape(props.get("cryptobom:note", ""))
        fix = html.escape(get_fix(c))

        crypto = c.get("cryptoProperties", {})
        asset_type = crypto.get("assetType", "algorithm")
        primitive = crypto.get("algorithmProperties", {}).get("primitive") or crypto.get("protocolProperties", {}).get("type", asset_type)
        nist_pq = crypto.get("algorithmProperties", {}).get("nistQuantumSecurityLevel")
        pq_label = f"L{nist_pq}" if nist_pq is not None else "—"

        score_sum += score
        sev_counts[severity] += 1
        if is_quantum:
            quantum_count += 1
        if is_blocked:
            blocked_count += 1

        badges = []
        if is_blocked:
            badges.append('<span class="badge blocked">BLOCKED</span>')
        if is_quantum:
            badges.append('<span class="badge quantum">QUANTUM RISK</span>')
        if not badges:
            badges.append('<span class="badge info">ADVISORY</span>')

        row_tags = f"{severity.lower()} {'quantum' if is_quantum else ''} {'blocked' if is_blocked else ''} {source}"
        rows_html.append(
            f'<tr data-tags="{html.escape(row_tags)}" data-sev="{html.escape(severity)}">'
            f'<td class="algo">{name}<div class="sub">{html.escape(primitive)}</div></td>'
            f'<td><code>{location}</code></td>'
            f'<td class="num">{line_str}</td>'
            f'<td class="num">{html.escape(pq_label)}</td>'
            f'<td class="num"><span class="score sev-{severity.lower()}">{score}</span></td>'
            f'<td>{"".join(badges)}</td>'
            f'<td class="fix">{fix}' + (f'<div class="sub">{note}</div>' if note else "") + '</td>'
            f'</tr>'
        )

    avg_score = round(score_sum / total, 1) if total else 0
    timestamp = html.escape(bom.get("metadata", {}).get("timestamp", "—"))
    spec_ver = html.escape(str(bom.get("specVersion", "1.6")))
    svg_chart = _build_bar_svg(sev_counts)

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CryptoBOM-Guard Dashboard</title>
<style>
  :root {{
    --navy: #14213d;
    --bg: #f5f7fa;
    --card: #ffffff;
    --border: #d8e0ea;
    --text: #0f172a;
    --muted: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Arial, sans-serif; background: var(--bg); color: var(--text); }}
  header {{ background: var(--navy); color: #f8fafc; padding: 28px 32px; }}
  header h1 {{ margin: 0 0 6px; font-size: 28px; }}
  header p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
  main {{ max-width: 1200px; margin: 0 auto; padding: 24px 32px 48px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }}
  .kpi-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); font-weight: 600; }}
  .kpi-value {{ font-size: 32px; font-weight: 700; margin-top: 6px; color: var(--navy); }}
  .kpi-value.danger {{ color: #dc2626; }}
  .kpi-value.warn {{ color: #d97706; }}
  .chart-card {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 24px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; }}
  .toolbar input {{ flex: 1; min-width: 220px; padding: 9px 12px; border: 1px solid var(--border); border-radius: 8px; font-size: 14px; }}
  .pill {{ padding: 7px 12px; border: 1px solid var(--border); background: #fff; border-radius: 999px; cursor: pointer; font-size: 13px; font-weight: 600; color: #334155; }}
  .pill.active {{ background: var(--navy); color: #fff; border-color: var(--navy); }}
  .table-wrap {{ overflow-x: auto; background: var(--card); border: 1px solid var(--border); border-radius: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #eef2f6; color: #1e293b; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #f8fafc; }}
  .algo {{ font-weight: 700; color: var(--navy); white-space: nowrap; }}
  .sub {{ font-size: 12px; color: var(--muted); font-weight: 400; margin-top: 3px; }}
  .num {{ text-align: right; white-space: nowrap; }}
  .fix {{ max-width: 340px; line-height: 1.4; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  .score {{ display: inline-block; padding: 3px 9px; border-radius: 999px; font-weight: 700; font-size: 13px; color: #fff; }}
  .sev-critical {{ background: #dc2626; }}
  .sev-high {{ background: #ea580c; }}
  .sev-medium {{ background: #d97706; }}
  .sev-low {{ background: #2563eb; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; margin: 0 4px 4px 0; }}
  .badge.blocked {{ background: #fee2e2; color: #991b1b; }}
  .badge.quantum {{ background: #fef3c7; color: #92400e; }}
  .badge.info {{ background: #e0f2fe; color: #075985; }}
</style>
</head>
<body>
<header>
  <h1>CryptoBOM-Guard Dashboard</h1>
  <p>CycloneDX {spec_ver} Cryptographic Bill of Materials · Generated {timestamp}</p>
</header>
<main>
  <section class="kpis">
    <div class="card"><div class="kpi-label">Total Findings</div><div class="kpi-value">{total}</div></div>
    <div class="card"><div class="kpi-label">Quantum-Vulnerable</div><div class="kpi-value danger">{quantum_count}</div></div>
    <div class="card"><div class="kpi-label">Blocked Legacy</div><div class="kpi-value warn">{blocked_count}</div></div>
    <div class="card"><div class="kpi-label">Average Risk Score</div><div class="kpi-value">{avg_score}</div></div>
  </section>

  <section class="card chart-card">
    <div>
      <div class="kpi-label" style="margin-bottom:8px;">Severity Distribution</div>
      <div style="font-size:13px;color:var(--muted);max-width:340px;">
        Scores reflect classical weakness plus harvest-now-decrypt-later (HNDL) quantum risk based on data confidentiality lifetime.
      </div>
    </div>
    {svg_chart}
  </section>

  <div class="toolbar">
    <input id="search" type="search" placeholder="Filter by algorithm, file, or remediation..." oninput="applyFilters()">
    <button class="pill active" onclick="setFilter('all', this)">All ({total})</button>
    <button class="pill" onclick="setFilter('quantum', this)">Quantum Risk ({quantum_count})</button>
    <button class="pill" onclick="setFilter('blocked', this)">Blocked ({blocked_count})</button>
    <button class="pill" onclick="setFilter('critical', this)">Critical</button>
    <button class="pill" onclick="setFilter('tls-active', this)">TLS Live</button>
  </div>

  <div class="table-wrap">
    <table id="findings">
      <thead>
        <tr>
          <th>Algorithm</th>
          <th>Location</th>
          <th class="num">Line</th>
          <th class="num">NIST PQ</th>
          <th class="num">Risk</th>
          <th>Status</th>
          <th>Recommended Remediation</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>
</main>
<script>
  let activeTag = 'all';
  function setFilter(tag, btn) {{
    activeTag = tag;
    document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }}
  function applyFilters() {{
    const q = document.getElementById('search').value.toLowerCase();
    document.querySelectorAll('#findings tbody tr').forEach(row => {{
      const tags = (row.dataset.tags || '').toLowerCase();
      const text = row.innerText.toLowerCase();
      const tagOk = activeTag === 'all' || tags.includes(activeTag);
      const qOk = !q || text.includes(q);
      row.style.display = (tagOk && qOk) ? '' : 'none';
    }});
  }}
</script>
</body>
</html>
"""

    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    print(f"Dashboard created: {out_path} ({total} findings)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate HTML dashboard from CBOM JSON")
    parser.add_argument("--cbom", default="cbom.json", help="Input CBOM JSON path")
    parser.add_argument("--output", default="dashboard.html", help="Output HTML path")
    args = parser.parse_args()
    generate_dashboard(pathlib.Path(args.cbom), pathlib.Path(args.output))


if __name__ == "__main__":
    main()
