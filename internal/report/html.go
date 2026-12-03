package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

type htmlData struct {
	Report       model.AuditReport
	ReportJSON   template.JS
	ScoreColor   string
	DashOffset   string
	CritCount    int
	HighCount    int
	MedCount     int
	LowCount     int
	GeneratedStr string
}

// RenderHTML generates a self-contained interactive HTML Compliance & QNX Secpol Attack-Graph Dashboard.
func RenderHTML(rep model.AuditReport) (string, error) {
	rawJSON, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	// Safely escape </script> sequences inside JSON
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	scoreColor := "#22c55e"
	switch {
	case rep.Score < 50:
		scoreColor = "#ef4444"
	case rep.Score < 80:
		scoreColor = "#f59e0b"
	}

	// SVG circle r=48 -> circumference ~= 301.59
	circ := 301.59
	offset := circ * (1.0 - float64(rep.Score)/100.0)

	data := htmlData{
		Report:       rep,
		ReportJSON:   template.JS(safeJSON),
		ScoreColor:   scoreColor,
		DashOffset:   fmt.Sprintf("%.2f", offset),
		CritCount:    rep.Summary[model.SeverityCritical],
		HighCount:    rep.Summary[model.SeverityHigh],
		MedCount:     rep.Summary[model.SeverityMedium],
		LowCount:     rep.Summary[model.SeverityLow],
		GeneratedStr: rep.GeneratedAt.Format("2006-01-02 15:04:05 UTC"),
	}

	tmpl, err := template.New("dashboard").Parse(dashboardTemplate)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

const dashboardTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>QNX-Guard Compliance &amp; Secpol Studio — {{.Report.TargetPath}}</title>
<style>
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --surface-2: #1e293b;
    --border: #273449;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #38bdf8;
    --ok: #22c55e;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Inter", sans-serif;
    background: radial-gradient(circle at top right, #162447 0%, var(--bg) 52%);
    color: var(--text);
    line-height: 1.5;
    min-height: 100vh;
    padding: 28px 32px 64px;
  }
  .container { max-width: 1380px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding-bottom: 22px; margin-bottom: 26px;
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .logo {
    width: 44px; height: 44px; border-radius: 10px;
    background: linear-gradient(135deg, #0284c7, #6366f1);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 18px; letter-spacing: -0.5px; color: #fff;
    box-shadow: 0 8px 24px rgba(2,132,199,0.35);
  }
  .brand h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.3px; }
  .brand p { font-size: 13px; color: var(--muted); }
  .meta-pills { display: flex; flex-wrap: wrap; gap: 8px; }
  .pill {
    background: var(--surface-2); border: 1px solid var(--border);
    padding: 5px 12px; border-radius: 999px; font-size: 12px; color: var(--muted);
  }
  .pill strong { color: var(--text); }

  .hero-grid {
    display: grid; grid-template-columns: 280px 1fr; gap: 20px; margin-bottom: 24px;
  }
  @media (max-width: 960px) { .hero-grid { grid-template-columns: 1fr; } }

  .card {
    background: rgba(17, 24, 39, 0.92);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px 22px;
    box-shadow: 0 10px 28px rgba(0,0,0,0.28);
  }
  .card h2 {
    font-size: 14px; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--muted); margin-bottom: 14px; font-weight: 600;
  }

  .score-box { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
  .gauge-wrap { position: relative; width: 136px; height: 136px; margin-bottom: 10px; }
  .gauge-wrap svg { transform: rotate(-90deg); width: 136px; height: 136px; }
  .gauge-center {
    position: absolute; inset: 0; display: flex; flex-direction: column;
    align-items: center; justify-content: center;
  }
  .gauge-num { font-size: 34px; font-weight: 800; line-height: 1; }
  .gauge-grade { font-size: 13px; color: var(--muted); margin-top: 4px; font-weight: 600; }

  .kpi-row {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 18px;
  }
  @media (max-width: 720px) { .kpi-row { grid-template-columns: repeat(2, 1fr); } }
  .kpi {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; border-left: 4px solid var(--accent);
  }
  .kpi.crit { border-left-color: var(--crit); }
  .kpi.high { border-left-color: var(--high); }
  .kpi.med  { border-left-color: var(--med); }
  .kpi.low  { border-left-color: var(--low); }
  .kpi .val { font-size: 28px; font-weight: 800; line-height: 1.1; }
  .kpi .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }

  .std-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; }
  @media (max-width: 1100px) { .std-grid { grid-template-columns: repeat(2, 1fr); } }
  .std-card {
    background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 10px; padding: 12px 14px;
  }
  .std-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .std-name { font-size: 13px; font-weight: 700; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 700; letter-spacing: 0.04em;
  }
  .badge-pass { background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.35); }
  .badge-fail { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }
  .bar-bg { height: 6px; background: #0f172a; border-radius: 99px; overflow: hidden; margin-bottom: 6px; }
  .bar-fill { height: 100%; border-radius: 99px; }
  .std-meta { font-size: 11px; color: var(--muted); }

  .section { margin-bottom: 24px; }
  .two-col { display: grid; grid-template-columns: 1.12fr 1fr; gap: 20px; }
  @media (max-width: 1060px) { .two-col { grid-template-columns: 1fr; } }
  #elf-table-wrap th, #elf-table-wrap td { padding: 9px 7px; font-size: 12px; }

  .graph-stage {
    background: #070d19; border: 1px solid var(--border); border-radius: 12px;
    min-height: 310px; overflow-x: auto; padding: 12px; position: relative;
  }
  .graph-legend {
    display: flex; flex-wrap: wrap; gap: 16px; font-size: 12px; color: var(--muted); margin-top: 10px;
  }
  .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em;
    color: var(--muted); padding: 10px 12px; border-bottom: 1px solid var(--border);
  }
  td { padding: 11px 12px; border-bottom: 1px solid rgba(39,52,73,0.6); vertical-align: top; }
  tr:hover td { background: rgba(56,189,248,0.04); }

  .chip {
    display: inline-block; padding: 2px 7px; border-radius: 5px; font-size: 11px; font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .chip-ok { background: rgba(34,197,94,0.16); color: #4ade80; }
  .chip-bad { background: rgba(239,68,68,0.18); color: #f87171; }
  .chip-warn { background: rgba(234,179,8,0.16); color: #facc15; }
  .chip-muted { background: rgba(148,163,184,0.14); color: #94a3b8; }

  .sev {
    display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 800;
  }
  .sev-CRITICAL { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }
  .sev-HIGH     { background: rgba(249,115,22,0.2); color: #fdba74; border: 1px solid rgba(249,115,22,0.45); }
  .sev-MEDIUM   { background: rgba(234,179,8,0.18); color: #fde047; border: 1px solid rgba(234,179,8,0.4); }
  .sev-LOW      { background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.35); }

  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
    margin-bottom: 14px;
  }
  .filter-group { display: flex; flex-wrap: wrap; gap: 6px; }
  .btn-filter {
    background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
    padding: 6px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .btn-filter.active, .btn-filter:hover { background: rgba(56,189,248,0.16); color: var(--accent); border-color: var(--accent); }
  .search-input {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
    padding: 7px 12px; border-radius: 8px; font-size: 13px; min-width: 240px;
  }
  .code-line {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    background: #070d19; border: 1px solid var(--border); padding: 4px 8px;
    border-radius: 6px; color: #cbd5e1; margin-top: 6px; display: block; word-break: break-all;
  }
  .fix-line { font-size: 12px; color: #86efac; margin-top: 6px; }
  .std-tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
  .std-tag {
    font-size: 10px; padding: 2px 6px; border-radius: 4px;
    background: rgba(129,140,248,0.15); color: #c7d2fe; border: 1px solid rgba(129,140,248,0.3);
  }
  footer {
    text-align: center; color: var(--muted); font-size: 12px; margin-top: 32px;
    padding-top: 18px; border-top: 1px solid var(--border);
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="logo">QG</div>
      <div>
        <h1>QNX-Guard Safety &amp; Security Policy Studio</h1>
        <p>Static &amp; Runtime Compliance Auditor for QNX OS 8.0 (mkifs · secpol · QNT_STACK ELF · slog2)</p>
      </div>
    </div>
    <div class="meta-pills">
      <span class="pill">Target: <strong>{{.Report.TargetPath}}</strong></span>
      <span class="pill">OS: <strong>{{.Report.TargetOS}}</strong></span>
      <span class="pill">Profile: <strong>{{.Report.Profile}}</strong></span>
      <span class="pill">Artifacts: <strong>{{.Report.ArtifactsCount}}</strong></span>
      <span class="pill">Generated: <strong>{{.GeneratedStr}}</strong></span>
    </div>
  </header>

  <div class="hero-grid">
    <div class="card score-box">
      <h2>Readiness Score</h2>
      <div class="gauge-wrap">
        <svg viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="48" fill="none" stroke="#1e293b" stroke-width="11"/>
          <circle cx="60" cy="60" r="48" fill="none" stroke="{{.ScoreColor}}" stroke-width="11"
                  stroke-linecap="round" stroke-dasharray="301.59" stroke-dashoffset="{{.DashOffset}}"/>
        </svg>
        <div class="gauge-center">
          <div class="gauge-num" style="color: {{.ScoreColor}}">{{.Report.Score}}</div>
          <div class="gauge-grade">Grade {{.Report.Grade}}</div>
        </div>
      </div>
      <div style="font-size: 12px; color: var(--muted);">Deterministic QNX 8.0 Gate</div>
    </div>

    <div class="card">
      <h2>Severity Breakdown &amp; Regulatory Readiness</h2>
      <div class="kpi-row">
        <div class="kpi crit"><div class="val">{{.CritCount}}</div><div class="lbl">Critical</div></div>
        <div class="kpi high"><div class="val">{{.HighCount}}</div><div class="lbl">High</div></div>
        <div class="kpi med"><div class="val">{{.MedCount}}</div><div class="lbl">Medium</div></div>
        <div class="kpi low"><div class="val">{{.LowCount}}</div><div class="lbl">Low</div></div>
      </div>
      <div class="std-grid">
        {{range .Report.Standards}}
        <div class="std-card">
          <div class="std-head">
            <span class="std-name">{{.Standard}}</span>
            {{if .Passed}}<span class="badge badge-pass">PASS</span>{{else}}<span class="badge badge-fail">FAIL</span>{{end}}
          </div>
          <div class="bar-bg">
            <div class="bar-fill" style="width: {{.Readiness}}%; background: {{if .Passed}}#22c55e{{else if ge .Readiness 60}}#f59e0b{{else}}#ef4444{{end}};"></div>
          </div>
          <div class="std-meta">{{.Readiness}}% · {{.TotalHits}} finding(s)</div>
        </div>
        {{end}}
      </div>
    </div>
  </div>

  <div class="two-col section">
    <div class="card">
      <h2>QNX 8.0 Secpol IPC &amp; Privilege Attack-Surface Graph</h2>
      <div class="graph-stage" id="secpol-graph-stage"></div>
      <div class="graph-legend">
        <span><i class="dot" style="background:#38bdf8;"></i>Sandboxed Secpol Type</span>
        <span><i class="dot" style="background:#ef4444;"></i>Over-Privileged / Dangerous PROCMGR_AID_*</span>
        <span><i class="dot" style="background:#a78bfa;"></i>Path-Space Resource (allow_attach)</span>
        <span>&rarr; IPC Channel Connect</span>
      </div>
    </div>

    <div class="card">
      <h2>ELF Binary Hardening (qchecksec-compatible)</h2>
      <div id="elf-table-wrap"></div>
    </div>
  </div>

  <div class="card section">
    <div class="toolbar">
      <h2 style="margin-bottom:0;">Audit Findings Explorer (<span id="finding-count">0</span>)</h2>
      <div class="filter-group" id="sev-filters">
        <button class="btn-filter active" data-sev="ALL">All</button>
        <button class="btn-filter" data-sev="CRITICAL">Critical</button>
        <button class="btn-filter" data-sev="HIGH">High</button>
        <button class="btn-filter" data-sev="MEDIUM">Medium</button>
        <button class="btn-filter" data-sev="LOW">Low</button>
      </div>
      <input id="search-box" class="search-input" type="text" placeholder="Filter by rule, file, or keyword...">
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th style="width:105px;">Severity</th>
            <th style="width:130px;">Rule / Cat</th>
            <th style="width:210px;">Location</th>
            <th>Finding, Evidence &amp; Remediation</th>
          </tr>
        </thead>
        <tbody id="findings-tbody"></tbody>
      </table>
    </div>
  </div>

  <footer>
    Generated by <strong>QNX-Guard v{{.Report.ToolVersion}}</strong> · Apache-2.0 Open-Source Developer Tooling for QNX OS 8.0 · Zero-Dependency Host Auditor
  </footer>
</div>

<script>
const REPORT = {{.ReportJSON}};

function esc(s) {
  return String(s || "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function renderSecpolGraph() {
  const stage = document.getElementById("secpol-graph-stage");
  const types = (REPORT.secpol && REPORT.secpol.types) || [];
  const edges = (REPORT.secpol && REPORT.secpol.channel_edges) || [];
  const attaches = (REPORT.secpol && REPORT.secpol.attach_edges) || [];
  const grants = (REPORT.secpol && REPORT.secpol.ability_grants) || [];

  if (types.length === 0) {
    stage.innerHTML = '<div style="padding:48px;text-align:center;color:#94a3b8;">No QNX secpol policy files discovered in target.</div>';
    return;
  }

  const dangerByType = {};
  const abilByType = {};
  grants.forEach(g => {
    if (!abilByType[g.type_name]) abilByType[g.type_name] = [];
    abilByType[g.type_name].push(g.subrange ? (g.ability + ":" + g.subrange) : g.ability);
    if (g.dangerous) dangerByType[g.type_name] = true;
  });

  const pathsByType = {};
  attaches.forEach(a => {
    if (!pathsByType[a.type_name]) pathsByType[a.type_name] = [];
    pathsByType[a.type_name].push(a.path_pattern);
  });

  const cols = Math.min(3, Math.max(1, types.length));
  const colW = 240, rowH = 128, padX = 24, padY = 24;
  const rows = Math.ceil(types.length / cols);
  const svgW = Math.max(680, cols * colW + padX * 2);
  const svgH = Math.max(280, rows * rowH + padY * 2 + 20);

  const pos = {};
  types.forEach((t, i) => {
    const c = i % cols;
    const r = Math.floor(i / cols);
    pos[t] = { x: padX + c * colW, y: padY + r * rowH, w: 206, h: 94 };
  });

  let svg = '<svg width="' + svgW + '" height="' + svgH + '" viewBox="0 0 ' + svgW + ' ' + svgH + '" xmlns="http://www.w3.org/2000/svg">';
  svg += '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8"/></marker></defs>';

  // Draw IPC channel edges first with smart anchor routing (side-to-side on same row, bottom-to-top across rows)
  edges.forEach(e => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    let x1, y1, x2, y2, cx, cy;
    if (a.y === b.y) {
      if (a.x < b.x) {
        x1 = a.x + a.w; y1 = a.y + a.h / 2;
        x2 = b.x;       y2 = b.y + b.h / 2;
      } else {
        x1 = a.x;       y1 = a.y + a.h / 2;
        x2 = b.x + b.w; y2 = b.y + b.h / 2;
      }
      cx = (x1 + x2) / 2; cy = y1 - 16;
    } else if (a.y < b.y) {
      x1 = a.x + a.w / 2; y1 = a.y + a.h;
      x2 = b.x + b.w / 2; y2 = b.y;
      cx = (x1 + x2) / 2; cy = (y1 + y2) / 2;
    } else {
      x1 = a.x + a.w / 2; y1 = a.y;
      x2 = b.x + b.w / 2; y2 = b.y + b.h;
      cx = (x1 + x2) / 2; cy = (y1 + y2) / 2;
    }
    svg += '<path d="M ' + x1 + ' ' + y1 + ' Q ' + cx + ' ' + cy + ' ' + x2 + ' ' + y2 + '" fill="none" stroke="#38bdf8" stroke-width="1.9" stroke-dasharray="4 3" marker-end="url(#arrow)" opacity="0.9"/>';
  });

  // Draw type nodes
  types.forEach(t => {
    const p = pos[t];
    const danger = !!dangerByType[t];
    const stroke = danger ? "#ef4444" : "#38bdf8";
    const fill = danger ? "rgba(239,68,68,0.14)" : "rgba(30,41,59,0.92)";
    const paths = (pathsByType[t] || []).slice(0, 2).join(", ");
    const abils = (abilByType[t] || []).slice(0, 2).join(", ");
    svg += '<g>';
    svg += '<rect x="' + p.x + '" y="' + p.y + '" width="' + p.w + '" height="' + p.h + '" rx="10" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.8"/>';
    svg += '<text x="' + (p.x + 12) + '" y="' + (p.y + 24) + '" fill="#f8fafc" font-size="13" font-weight="700" font-family="ui-monospace,monospace">' + esc(t) + '</text>';
    svg += '<text x="' + (p.x + 12) + '" y="' + (p.y + 44) + '" fill="' + (danger ? "#fca5a5" : "#94a3b8") + '" font-size="10.5" font-family="ui-monospace,monospace">' + esc(abils ? ("aid: " + abils).slice(0, 29) : "aid: minimal") + '</text>';
    svg += '<text x="' + (p.x + 12) + '" y="' + (p.y + 64) + '" fill="#c4b5fd" font-size="10.5" font-family="ui-monospace,monospace">' + esc(paths ? ("path: " + paths).slice(0, 29) : "path: none") + '</text>';
    svg += '<text x="' + (p.x + 12) + '" y="' + (p.y + 82) + '" fill="' + (danger ? "#f87171" : "#4ade80") + '" font-size="10" font-weight="700">' + (danger ? "RISK: OVER-PRIVILEGED" : "SANDBOXED") + '</text>';
    svg += '</g>';
  });

  svg += '</svg>';
  stage.innerHTML = svg;
}

function renderELFTable() {
  const wrap = document.getElementById("elf-table-wrap");
  const bins = REPORT.elf_binaries || [];
  if (bins.length === 0) {
    wrap.innerHTML = '<div style="padding:36px;text-align:center;color:#94a3b8;">No ELF binaries found in target.</div>';
    return;
  }
  const chip = (ok, yes, no) => '<span class="chip ' + (ok ? 'chip-ok' : 'chip-bad') + '">' + (ok ? yes : no) + '</span>';
  let html = '<div style="overflow-x:auto;"><table><thead><tr><th>Binary</th><th>PIE</th><th>RELRO</th><th>NX</th><th>QNT_STACK</th><th>Canary</th><th>PAC</th></tr></thead><tbody>';
  bins.forEach(b => {
    const relroCls = b.relro === "Full" ? "chip-ok" : (b.relro === "Partial" ? "chip-warn" : "chip-bad");
    const qnt = b.qnt_stack_present ? chip(b.qnt_stack_noexec, "NX", "EXEC") : '<span class="chip chip-muted">N/A</span>';
    html += '<tr>'
      + '<td style="font-family:ui-monospace,monospace;font-size:12px;">' + esc(b.file) + '<div style="color:#64748b;font-size:11px;">' + esc(b.machine) + '</div></td>'
      + '<td>' + chip(b.pie, "YES", "NO") + '</td>'
      + '<td><span class="chip ' + relroCls + '">' + esc(b.relro) + '</span></td>'
      + '<td>' + chip(b.nx, "NX", "EXEC") + '</td>'
      + '<td>' + qnt + '</td>'
      + '<td>' + chip(b.stack_canary, "YES", "NO") + '</td>'
      + '<td>' + (b.machine.indexOf("AARCH64") >= 0 ? chip(b.aarch64_pac, "PAC", "NO") : '<span class="chip chip-muted">N/A</span>') + '</td>'
      + '</tr>';
  });
  html += '</tbody></table></div>';
  wrap.innerHTML = html;
}

let activeSev = "ALL";
function renderFindings() {
  const q = (document.getElementById("search-box").value || "").toLowerCase();
  const list = (REPORT.findings || []).filter(f => {
    if (activeSev !== "ALL" && f.severity !== activeSev) return false;
    if (q) {
      const hay = (f.rule_id + " " + f.category + " " + f.file + " " + f.title + " " + f.description + " " + f.evidence).toLowerCase();
      if (hay.indexOf(q) < 0) return false;
    }
    return true;
  });

  document.getElementById("finding-count").textContent = list.length;
  const tbody = document.getElementById("findings-tbody");
  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:30px;color:#4ade80;font-weight:600;">No matching findings — QNX 8.0 target passes active filter.</td></tr>';
    return;
  }

  tbody.innerHTML = list.map(f => {
    const loc = f.line > 0 ? (f.file + ":" + f.line) : f.file;
    const tags = (f.compliance || []).map(c => '<span class="std-tag">' + esc(c.standard + " " + c.clause) + '</span>').join("");
    return '<tr>'
      + '<td><span class="sev sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span></td>'
      + '<td style="font-family:ui-monospace,monospace;font-size:12px;"><strong>' + esc(f.rule_id) + '</strong><div style="color:#94a3b8;font-size:11px;">' + esc(f.category) + '</div></td>'
      + '<td style="font-family:ui-monospace,monospace;font-size:12px;color:#cbd5e1;word-break:break-word;">' + esc(loc) + '</td>'
      + '<td><div style="font-weight:700;margin-bottom:3px;">' + esc(f.title) + '</div>'
      + '<div style="font-size:12.5px;color:#cbd5e1;">' + esc(f.description) + '</div>'
      + (f.evidence ? '<code class="code-line">' + esc(f.evidence) + '</code>' : '')
      + '<div class="fix-line"><strong>Remediation:</strong> ' + esc(f.remediation) + '</div>'
      + (tags ? '<div class="std-tags">' + tags + '</div>' : '')
      + '</td></tr>';
  }).join("");
}

document.querySelectorAll("#sev-filters .btn-filter").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#sev-filters .btn-filter").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeSev = btn.getAttribute("data-sev");
    renderFindings();
  });
});
document.getElementById("search-box").addEventListener("input", renderFindings);

renderSecpolGraph();
renderELFTable();
renderFindings();
</script>
</body>
</html>
`
