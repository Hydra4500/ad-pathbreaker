from flask import Flask, request, render_template_string, jsonify, Response, stream_with_context
from werkzeug.utils import secure_filename
from attack import analyze_zip_graph, analyze_ldap_graph, remote_access_findings
from scanner import run_scan
from cve_lookup import search_cves, search_cves_batch
from orchestrator import run_concurrent

import os
import json
import threading
import webbrowser
from queue import Queue

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
# HTML template — dark terminal / cyber-ops aesthetic
# Fonts: JetBrains Mono (mono data) + Syne (headers)
# Palette: near-black bg, acid-green accent, amber warnings, red critical
# ─────────────────────────────────────────────────────────────────────────────
HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AD Attack Path Analyser</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">

<style>
/* ── Reset & base ─────────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

:root {
  --bg:        #090b0f;
  --surface:   #0f1318;
  --surface2:  #161b22;
  --border:    #1e2730;
  --border2:   #2a3440;
  --green:     #00ff87;
  --green-dim: #00cc6a;
  --green-bg:  rgba(0,255,135,.06);
  --amber:     #ffb300;
  --amber-bg:  rgba(255,179,0,.07);
  --red:       #ff4545;
  --red-bg:    rgba(255,69,69,.07);
  --blue:      #4da6ff;
  --blue-bg:   rgba(77,166,255,.07);
  --text:      #c9d1d9;
  --text-dim:  #6e7a86;
  --text-faint:#3a4450;
  --mono:      'JetBrains Mono', monospace;
  --sans:      'Syne', sans-serif;
  --radius:    6px;
}

html { scroll-behavior: smooth; }

body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 13px;
  line-height: 1.6;
  min-height: 100vh;
  /* subtle grid texture */
  background-image:
    linear-gradient(rgba(0,255,135,.015) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,255,135,.015) 1px, transparent 1px);
  background-size: 40px 40px;
}

/* ── Scrollbar ────────────────────────────────────────── */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--border2); border-radius: 3px; }

/* ── Layout ───────────────────────────────────────────── */
.shell {
  max-width: 1100px;
  margin: 0 auto;
  padding: 0 24px 80px;
}

/* ── Header ───────────────────────────────────────────── */
header {
  padding: 40px 0 32px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 36px;
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 20px;
  flex-wrap: wrap;
}

.logo {
  display: flex;
  align-items: center;
  gap: 14px;
}

.logo-icon {
  width: 42px;
  height: 42px;
  border: 1.5px solid var(--green);
  border-radius: var(--radius);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--green);
  font-size: 18px;
  flex-shrink: 0;
  box-shadow: 0 0 18px rgba(0,255,135,.15);
}

.logo-text h1 {
  font-family: var(--sans);
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -.3px;
  color: #fff;
}

.logo-text p {
  font-size: 11px;
  color: var(--text-dim);
  letter-spacing: .5px;
  text-transform: uppercase;
}

.badge {
  font-size: 10px;
  padding: 3px 10px;
  border-radius: 20px;
  font-weight: 700;
  letter-spacing: .8px;
  text-transform: uppercase;
}
.badge-green { background: var(--green-bg); color: var(--green); border: 1px solid rgba(0,255,135,.2); }
.badge-amber { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(255,179,0,.2); }

/* ── Card ─────────────────────────────────────────────── */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
}

.card-header {
  padding: 14px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 10px;
  background: var(--surface2);
}

.card-header .dot {
  width: 7px; height: 7px;
  border-radius: 50%;
  background: var(--green);
  box-shadow: 0 0 6px var(--green);
  flex-shrink: 0;
}

.card-header h2 {
  font-family: var(--sans);
  font-size: 13px;
  font-weight: 700;
  color: #fff;
  letter-spacing: .2px;
}

.card-header .path {
  font-size: 11px;
  color: var(--text-faint);
  margin-left: auto;
}

.card-body { padding: 24px; }

/* ── Tab switcher ─────────────────────────────────────── */
.tabs {
  display: flex;
  gap: 2px;
  margin-bottom: 24px;
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 3px;
}

.tab {
  flex: 1;
  padding: 9px 16px;
  border-radius: 4px;
  border: none;
  background: transparent;
  color: var(--text-dim);
  font-family: var(--mono);
  font-size: 12px;
  cursor: pointer;
  transition: all .18s ease;
  text-align: center;
  letter-spacing: .3px;
}

.tab.active {
  background: var(--surface);
  color: var(--green);
  border: 1px solid rgba(0,255,135,.2);
  box-shadow: 0 0 12px rgba(0,255,135,.08);
}

.tab-panel { display: none; }
.tab-panel.active { display: block; }

/* ── Form fields ──────────────────────────────────────── */
.field { margin-bottom: 18px; }

.field label {
  display: block;
  font-size: 11px;
  color: var(--text-dim);
  text-transform: uppercase;
  letter-spacing: .8px;
  margin-bottom: 7px;
}

.field input[type="text"],
.field input[type="password"] {
  width: 100%;
  background: var(--bg);
  border: 1px solid var(--border2);
  border-radius: var(--radius);
  color: var(--text);
  font-family: var(--mono);
  font-size: 13px;
  padding: 10px 14px;
  outline: none;
  transition: border-color .15s, box-shadow .15s;
}

.field input[type="text"]:focus,
.field input[type="password"]:focus {
  border-color: var(--green);
  box-shadow: 0 0 0 3px rgba(0,255,135,.08);
}

.field input::placeholder { color: var(--text-faint); }

/* ── File drop zone ───────────────────────────────────── */
.dropzone {
  border: 1.5px dashed var(--border2);
  border-radius: var(--radius);
  padding: 30px 20px;
  text-align: center;
  cursor: pointer;
  transition: all .2s ease;
  position: relative;
  background: var(--bg);
}

.dropzone:hover, .dropzone.dragover {
  border-color: var(--green);
  background: var(--green-bg);
}

.dropzone input[type="file"] {
  position: absolute; inset: 0;
  width: 100%; height: 100%;
  opacity: 0; cursor: pointer;
}

.dropzone-icon { font-size: 28px; margin-bottom: 8px; color: var(--text-faint); }
.dropzone-label { font-size: 12px; color: var(--text-dim); }
.dropzone-label span { color: var(--green); }
.dropzone-hint { font-size: 10px; color: var(--text-faint); margin-top: 4px; }
.dropzone-filename { margin-top: 10px; font-size: 11px; color: var(--green); display: none; }

/* ── Submit button ────────────────────────────────────── */
.btn-run {
  width: 100%;
  padding: 13px;
  background: var(--green);
  color: #000;
  font-family: var(--sans);
  font-size: 14px;
  font-weight: 700;
  border: none;
  border-radius: var(--radius);
  cursor: pointer;
  letter-spacing: .5px;
  transition: opacity .15s, transform .1s;
  margin-top: 6px;
}

.btn-run:hover { opacity: .88; }
.btn-run:active { transform: scale(.99); }

.btn-run.loading {
  opacity: .5;
  cursor: not-allowed;
  pointer-events: none;
}

/* ── Loader ───────────────────────────────────────────── */
#loader {
  display: none;
  align-items: center;
  gap: 12px;
  padding: 16px 20px;
  background: var(--green-bg);
  border: 1px solid rgba(0,255,135,.15);
  border-radius: var(--radius);
  margin-top: 16px;
  font-size: 12px;
  color: var(--green);
}

#loader.show { display: flex; }

.spinner {
  width: 16px; height: 16px;
  border: 2px solid rgba(0,255,135,.2);
  border-top-color: var(--green);
  border-radius: 50%;
  animation: spin .7s linear infinite;
  flex-shrink: 0;
}

@keyframes spin { to { transform: rotate(360deg); } }

/* ── Results layout ───────────────────────────────────── */
.results { margin-top: 40px; display: grid; gap: 20px; }

/* ── Section label ────────────────────────────────────── */
.section-label {
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 1.2px;
  color: var(--text-faint);
  margin-bottom: 14px;
  display: flex;
  align-items: center;
  gap: 8px;
}

.section-label::after {
  content: '';
  flex: 1;
  height: 1px;
  background: var(--border);
}

/* ── Severity rows ────────────────────────────────────── */
.path-list { display: grid; gap: 6px; }

.path-item {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 10px 14px;
  border-radius: var(--radius);
  border: 1px solid transparent;
  font-size: 12px;
  line-height: 1.5;
  animation: fadeIn .3s ease both;
}

@keyframes fadeIn { from { opacity:0; transform: translateY(4px); } to { opacity:1; transform: none; } }

.path-item.critical { background: var(--red-bg);   border-color: rgba(255,69,69,.15);  }
.path-item.high     { background: var(--amber-bg);  border-color: rgba(255,179,0,.15);  }
.path-item.medium   { background: var(--blue-bg);   border-color: rgba(77,166,255,.15); }
.path-item.path     { background: var(--surface2);  border-color: var(--border);        }
.path-item.info     { background: transparent;      border-color: var(--border);        }

.sev-tag {
  font-size: 9px;
  font-weight: 700;
  letter-spacing: .8px;
  text-transform: uppercase;
  padding: 2px 7px;
  border-radius: 3px;
  flex-shrink: 0;
  margin-top: 1px;
}

.sev-tag.critical { background: rgba(255,69,69,.15);   color: var(--red);   }
.sev-tag.high     { background: rgba(255,179,0,.15);    color: var(--amber); }
.sev-tag.medium   { background: rgba(77,166,255,.15);   color: var(--blue);  }
.sev-tag.path     { background: rgba(255,255,255,.06);  color: var(--text-dim); }
.sev-tag.info     { background: rgba(255,255,255,.04);  color: var(--text-faint); }

.path-text { color: var(--text); }
.path-text .arrow { color: var(--text-faint); }

/* ── Scan table ───────────────────────────────────────── */
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

th {
  text-align: left;
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: .8px;
  color: var(--text-faint);
  padding: 8px 12px;
  border-bottom: 1px solid var(--border);
}

td {
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  color: var(--text);
}

tr:last-child td { border-bottom: none; }

tr:hover td { background: var(--surface2); }

.port-badge {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 3px;
  font-size: 11px;
  background: var(--surface2);
  border: 1px solid var(--border2);
  color: var(--green);
}

/* ── CVE chips ────────────────────────────────────────── */
.cve-list { display: grid; gap: 6px; }

.cve-item {
  padding: 9px 14px;
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  font-size: 12px;
  display: flex;
  align-items: center;
  gap: 10px;
  animation: fadeIn .3s ease both;
}

.cve-id { color: var(--red); font-weight: 700; flex-shrink: 0; }
.cve-rest { color: var(--text-dim); }

/* ── Combined risk banner ─────────────────────────────── */
.risk-banner {
  padding: 18px 20px;
  background: rgba(255,69,69,.06);
  border: 1px solid rgba(255,69,69,.2);
  border-radius: var(--radius);
  display: flex;
  align-items: center;
  gap: 16px;
}

.risk-icon { font-size: 24px; flex-shrink: 0; }
.risk-title { font-family: var(--sans); font-size: 14px; font-weight: 700; color: var(--red); }
.risk-desc  { font-size: 11px; color: var(--text-dim); margin-top: 3px; }

/* ── Stats row ────────────────────────────────────────── */
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 12px;
  margin-bottom: 24px;
}

.stat {
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
}

.stat-num {
  font-family: var(--sans);
  font-size: 26px;
  font-weight: 800;
  line-height: 1;
  margin-bottom: 4px;
}

.stat-num.red    { color: var(--red);   }
.stat-num.amber  { color: var(--amber); }
.stat-num.blue   { color: var(--blue);  }
.stat-num.green  { color: var(--green); }

.stat-label { font-size: 10px; color: var(--text-faint); text-transform: uppercase; letter-spacing: .6px; }

/* ── Empty state ──────────────────────────────────────── */
.empty {
  text-align: center;
  padding: 40px 20px;
  color: var(--text-faint);
  font-size: 12px;
}

.empty-icon { font-size: 32px; margin-bottom: 10px; opacity: .4; }

/* ── Footer ───────────────────────────────────────────── */
footer {
  margin-top: 60px;
  padding-top: 20px;
  border-top: 1px solid var(--border);
  font-size: 10px;
  color: var(--text-faint);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
</head>

<body>
<div class="shell">

  <!-- Header -->
  <header>
    <div class="logo">
      <div class="logo-icon">⬡</div>
      <div class="logo-text">
        <h1>AD Attack Path Analyser</h1>
        <p>Cross-platform &nbsp;·&nbsp; Active Directory &nbsp;·&nbsp; v2.0</p>
      </div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-green">● Live</span>
      <span class="badge badge-amber">Authorised Use Only</span>
    </div>
  </header>

  <!-- Input card -->
  <div class="card">
    <div class="card-header">
      <div class="dot"></div>
      <h2>Configuration</h2>
      <span class="path">~/analyser/config</span>
    </div>
    <div class="card-body">

      <form method="POST" enctype="multipart/form-data" id="mainForm">

        <!-- Target IP field (shared) -->
        <div class="field">
          <label>Target IP / Subnet</label>
          <input type="text" name="target" placeholder="192.168.1.0/24 or 10.0.0.5"
                 value="{{ form_target or '' }}">
        </div>

        <!-- Mode tabs -->
        <div class="tabs" role="tablist">
          <button type="button" class="tab active" data-tab="zip" role="tab">
            📦 &nbsp;SharpHound ZIP
          </button>
          <button type="button" class="tab" data-tab="ldap" role="tab">
            🌐 &nbsp;Live LDAP
          </button>
        </div>
        <input type="hidden" name="mode" id="modeInput" value="zip">

        <!-- ZIP panel -->
        <div class="tab-panel active" id="panel-zip">
          <div class="field">
            <label>SharpHound ZIP Export</label>
            <div class="dropzone" id="dropzone">
              <input type="file" name="file" id="fileInput" accept=".zip">
              <div class="dropzone-icon">↑</div>
              <div class="dropzone-label">Drop ZIP here or <span>browse</span></div>
              <div class="dropzone-hint">.zip files only · SharpHound export</div>
              <div class="dropzone-filename" id="fileName"></div>
            </div>
          </div>
        </div>

        <!-- LDAP panel -->
        <div class="tab-panel" id="panel-ldap">
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px;">
            <div class="field" style="margin:0;">
              <label>Domain Controller IP</label>
              <input type="text" name="dc_ip" placeholder="10.0.0.1"
                     value="{{ form_dc_ip or '' }}">
            </div>
            <div class="field" style="margin:0;">
              <label>Base DN <span style="color:var(--text-faint);font-size:10px;">(leave blank = auto)</span></label>
              <input type="text" name="base_dn" placeholder="DC=corp,DC=example,DC=com"
                     value="{{ form_base_dn or '' }}">
            </div>
            <div class="field" style="margin:0;">
              <label>Username</label>
              <input type="text" name="ldap_user" placeholder="DOMAIN\\user or user@domain"
                     value="{{ form_ldap_user or '' }}">
            </div>
            <div class="field" style="margin:0;">
              <label>Password</label>
              <input type="password" name="ldap_pass" placeholder="••••••••">
            </div>
          </div>

          <!-- Task 3: LDAPS toggle. Full-width directly under the fields so it's
               clearly visible, not buried. Unchecked by default to preserve the
               current behaviour (plaintext LDAP on 389) for existing users. -->
          <div class="field" style="margin:16px 0 0;display:flex;align-items:center;gap:10px;">
            <input type="checkbox" name="use_ldaps" id="useLdaps" value="1"
                   {% if form_use_ldaps %}checked{% endif %}
                   style="width:16px;height:16px;accent-color:var(--green);cursor:pointer;flex-shrink:0;">
            <label for="useLdaps"
                   style="margin:0;text-transform:none;letter-spacing:0;color:var(--text);cursor:pointer;">
              Use LDAPS (encrypted) — connect over TLS on port 636 instead of plaintext 389
            </label>
          </div>

          <!-- Kerberos/GSSAPI toggle: for DCs with NTLM disabled that refuse a
               simple bind. Requires `kinit` beforehand and the DC's FQDN. -->
          <div class="field" style="margin:12px 0 0;display:flex;align-items:center;gap:10px;">
            <input type="checkbox" name="use_kerberos" id="useKerberos" value="1"
                   {% if form_use_kerberos %}checked{% endif %}
                   style="width:16px;height:16px;accent-color:var(--green);cursor:pointer;flex-shrink:0;">
            <label for="useKerberos"
                   style="margin:0;text-transform:none;letter-spacing:0;color:var(--text);cursor:pointer;">
              Use Kerberos/GSSAPI — bind with your current ticket (run <code>kinit</code> first; use the DC FQDN). For NTLM-disabled DCs.
            </label>
          </div>
        </div>

        <div style="margin-top:22px;">
          <button type="submit" class="btn-run" id="runBtn">▶ &nbsp; Run Analysis</button>
        </div>

        <div id="loader">
          <div class="spinner"></div>
          <span id="loaderMsg">Initialising scan...</span>
        </div>

      </form>
    </div>
  </div>

  <!-- ─── LIVE STREAMING RESULTS (filled by /scan/stream as each stage finishes) ─── -->
  <div class="results" id="stream-results" style="display:none;">
    <div class="stats">
      <div class="stat"><div class="stat-num red" id="s-crit">0</div><div class="stat-label">Critical</div></div>
      <div class="stat"><div class="stat-num amber" id="s-high">0</div><div class="stat-label">High</div></div>
      <div class="stat"><div class="stat-num blue" id="s-med">0</div><div class="stat-label">Medium</div></div>
      <div class="stat"><div class="stat-num green" id="s-ports">0</div><div class="stat-label">Open Ports</div></div>
      <div class="stat"><div class="stat-num" style="color:var(--text-dim);" id="s-cves">0</div><div class="stat-label">CVEs Found</div></div>
    </div>
    <div class="path" id="s-status" style="margin:2px 2px 12px;color:var(--text-dim);"></div>

    <div class="card" id="s-graph-card" style="display:none;">
      <div class="card-header">
        <div class="dot" style="background:var(--red);box-shadow:0 0 6px var(--red);"></div>
        <h2>Attack Graph</h2>
        <span class="path">click a node/edge · solid = escalation · dashed = informational</span>
        <select id="s-owned" title="Highlight confirmed paths from a starting/owned principal"
                style="margin-left:auto;background:var(--surface2);color:var(--text);border:1px solid var(--border2);font-family:var(--mono);font-size:11px;padding:4px 6px;border-radius:4px;max-width:260px;">
          <option value="">Owned principal: none</option>
        </select>
      </div>
      <div class="card-body" style="padding:0;display:flex;flex-wrap:wrap;">
        <div id="s-attack-graph" style="height:520px;flex:1 1 60%;min-width:320px;background:var(--bg);"></div>
        <div id="s-graph-panel" style="flex:1 1 32%;min-width:240px;border-left:1px solid var(--border);padding:14px;font-size:12px;color:var(--text-dim);overflow:auto;max-height:520px;">
          Click a node or edge to see its source evidence and the remediation step.
        </div>
      </div>
    </div>

    <div class="card" id="s-paths-card" style="display:none;">
      <div class="card-header">
        <div class="dot" style="background:var(--red);box-shadow:0 0 6px var(--red);"></div>
        <h2>Attack Paths</h2><span class="path" id="s-paths-count"></span>
      </div>
      <div class="card-body"><div class="path-list" id="s-paths"></div></div>
    </div>

    <div class="card" id="s-scan-card" style="display:none;">
      <div class="card-header">
        <div class="dot" style="background:var(--blue);box-shadow:0 0 6px var(--blue);"></div>
        <h2>Network Scan</h2><span class="path" id="s-scan-count"></span>
      </div>
      <div class="card-body" style="padding:0;">
        <table><thead><tr><th>Host</th><th>Port</th><th>Service</th></tr></thead><tbody id="s-scan"></tbody></table>
      </div>
    </div>

    <div class="card" id="s-cve-card" style="display:none;">
      <div class="card-header">
        <div class="dot" style="background:var(--amber);box-shadow:0 0 6px var(--amber);"></div>
        <h2>CVE Vulnerabilities</h2><span class="path" id="s-cve-count"></span>
      </div>
      <div class="card-body"><div class="cve-list" id="s-cve"></div></div>
    </div>

    <div class="card" id="s-error-card" style="display:none;">
      <div class="card-header"><div class="dot" style="background:var(--red);"></div><h2>Error</h2></div>
      <div class="card-body"><p id="s-error" style="color:var(--red);font-size:12px;"></p></div>
    </div>
  </div>

  <!-- ─── RESULTS ─────────────────────────────────────── -->
  {% if any_results %}
  <div class="results">

    <!-- Stats summary -->
    <div class="stats">
      <div class="stat">
        <div class="stat-num red">{{ critical_count }}</div>
        <div class="stat-label">Critical</div>
      </div>
      <div class="stat">
        <div class="stat-num amber">{{ high_count }}</div>
        <div class="stat-label">High</div>
      </div>
      <div class="stat">
        <div class="stat-num blue">{{ medium_count }}</div>
        <div class="stat-label">Medium</div>
      </div>
      <div class="stat">
        <div class="stat-num green">{{ scan_results|length }}</div>
        <div class="stat-label">Open Ports</div>
      </div>
      <div class="stat">
        <div class="stat-num" style="color:var(--text-dim);">{{ cve_results|length }}</div>
        <div class="stat-label">CVEs Found</div>
      </div>
    </div>

    <!-- Combined risk banner -->
    {% if scan_results and attack_paths %}
    <div class="risk-banner">
      <div class="risk-icon">⚠</div>
      <div>
        <div class="risk-title">High Combined Risk Detected</div>
        <div class="risk-desc">
          AD services are network-exposed and misconfigurations are present —
          remote exploitation paths exist without physical access.
        </div>
      </div>
    </div>
    {% endif %}

    <!-- Attack graph (interactive node-link; Cytoscape) -->
    {% if attack_paths %}
    <div class="card">
      <div class="card-header">
        <div class="dot" style="background:var(--red);box-shadow:0 0 6px var(--red);"></div>
        <h2>Attack Graph</h2>
        <span class="path">click a node/edge · solid = escalation · dashed = informational</span>
        <select id="owned-principal" title="Highlight confirmed paths from a starting/owned principal"
                style="margin-left:auto;background:var(--surface2);color:var(--text);border:1px solid var(--border2);font-family:var(--mono);font-size:11px;padding:4px 6px;border-radius:4px;max-width:260px;">
          <option value="">Owned principal: none</option>
        </select>
      </div>
      <div class="card-body" style="padding:0;display:flex;flex-wrap:wrap;">
        <div id="attack-graph" style="height:520px;flex:1 1 60%;min-width:320px;background:var(--bg);"></div>
        <div id="graph-panel" style="flex:1 1 32%;min-width:240px;border-left:1px solid var(--border);padding:14px;font-size:12px;color:var(--text-dim);overflow:auto;max-height:520px;">
          Click a node or edge to see its source evidence and the remediation step.
        </div>
      </div>
    </div>
    {% endif %}

    <!-- Attack paths -->
    {% if attack_paths %}
    <div class="card">
      <div class="card-header">
        <div class="dot" style="background:var(--red);box-shadow:0 0 6px var(--red);"></div>
        <h2>Attack Paths</h2>
        <span class="path">{{ attack_paths|length }} finding(s)</span>
      </div>
      <div class="card-body">
        <div class="path-list">
          {% for a in attack_paths %}
          {% set sev = 'critical' if a.startswith('[CRITICAL]')
                  else 'high'     if a.startswith('[HIGH]')
                  else 'medium'   if a.startswith('[MEDIUM]')
                  else 'path'     if a.startswith('[PATH]')
                  else 'info' %}
          {% set label = 'CRITICAL' if sev=='critical'
                    else 'HIGH'     if sev=='high'
                    else 'MEDIUM'   if sev=='medium'
                    else 'PATH'     if sev=='path'
                    else 'INFO' %}
          <div class="path-item {{ sev }}" style="animation-delay: {{ loop.index0 * 0.04 }}s">
            <span class="sev-tag {{ sev }}">{{ label }}</span>
            <span class="path-text">
              {{ a | replace('[CRITICAL]','') | replace('[HIGH]','') | replace('[MEDIUM]','') | replace('[PATH]','') | replace('[INFO]','') }}
            </span>
          </div>
          {% endfor %}
        </div>
      </div>
    </div>
    {% endif %}

    <!-- Scan results -->
    {% if scan_results %}
    <div class="card">
      <div class="card-header">
        <div class="dot" style="background:var(--blue);box-shadow:0 0 6px var(--blue);"></div>
        <h2>Network Scan</h2>
        <span class="path">{{ scan_results|length }} host(s)</span>
      </div>
      <div class="card-body" style="padding:0;">
        <table>
          <thead>
            <tr>
              <th>Host</th>
              <th>Port</th>
              <th>Service</th>
            </tr>
          </thead>
          <tbody>
            {% for r in scan_results %}
            <tr>
              <td>{{ r.host }}</td>
              <td><span class="port-badge">{{ r.port }}</span></td>
              <td>{{ r.identifier }}</td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
    {% endif %}

    <!-- CVEs -->
    {% if cve_results %}
    <div class="card">
      <div class="card-header">
        <div class="dot" style="background:var(--amber);box-shadow:0 0 6px var(--amber);"></div>
        <h2>CVE Vulnerabilities</h2>
        <span class="path">{{ cve_results|length }} found</span>
      </div>
      <div class="card-body">
        <div class="cve-list">
          {% for c in cve_results %}
          {% set parts = c.split(' → ') %}
          <div class="cve-item" style="animation-delay:{{ loop.index0 * 0.03 }}s">
            <span class="cve-id">{{ parts[1] if parts|length > 1 else c }}</span>
            <span class="cve-rest">{{ parts[0] }}</span>
          </div>
          {% endfor %}
        </div>
      </div>
    </div>
    {% endif %}

    <!-- Error -->
    {% if error %}
    <div class="card">
      <div class="card-header">
        <div class="dot" style="background:var(--red);"></div>
        <h2>Error</h2>
      </div>
      <div class="card-body">
        <p style="color:var(--red);font-size:12px;">{{ error }}</p>
      </div>
    </div>
    {% endif %}

  </div>
  {% endif %}

  <footer>
    <span>AD Attack Path Analyser · Cross-Platform Edition</span>
    <span>Authorised penetration testing use only</span>
  </footer>

</div>

<script>
/* ── Tab switching ───────────────────────── */
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    tab.classList.add('active');
    const panel = document.getElementById('panel-' + tab.dataset.tab);
    if (panel) panel.classList.add('active');
    document.getElementById('modeInput').value = tab.dataset.tab;
  });
});

/* ── Restore active tab after POST ──────── */
const savedMode = "{{ form_mode or 'zip' }}";
if (savedMode !== 'zip') {
  const t = document.querySelector('[data-tab="' + savedMode + '"]');
  if (t) t.click();
}

/* ── File drop zone ──────────────────────── */
const dz = document.getElementById('dropzone');
const fi = document.getElementById('fileInput');
const fn = document.getElementById('fileName');

fi.addEventListener('change', () => {
  if (fi.files[0]) {
    fn.textContent = '✔ ' + fi.files[0].name;
    fn.style.display = 'block';
  }
});

['dragover','dragleave','drop'].forEach(evt => {
  dz.addEventListener(evt, e => {
    e.preventDefault();
    dz.classList.toggle('dragover', evt === 'dragover');
    if (evt === 'drop' && e.dataTransfer.files[0]) {
      fi.files = e.dataTransfer.files;
      fn.textContent = '✔ ' + e.dataTransfer.files[0].name;
      fn.style.display = 'block';
    }
  });
});

/* ── Loading state ───────────────────────── */
const loaderMsgs = [
  'Initialising scan...',
  'Querying open ports...',
  'Looking up CVEs...',
  'Enumerating AD relationships...',
  'Running BFS path analysis...',
  'Building attack graph...',
];

/* ── Submit: stream results as each stage finishes (scan→CVE run concurrently
      with AD analysis server-side). Falls back to a normal POST without JS. ── */
document.getElementById('mainForm').addEventListener('submit', function (e) {
  const btn = document.getElementById('runBtn');
  const loader = document.getElementById('loader');
  const msg = document.getElementById('loaderMsg');

  // No streaming support → let the form POST normally (server-rendered page).
  if (!window.fetch || !window.ReadableStream) {
    btn.classList.add('loading'); btn.textContent = '⏳  Running...'; loader.classList.add('show');
    return;
  }
  e.preventDefault();
  btn.classList.add('loading'); btn.textContent = '⏳  Running...'; loader.classList.add('show');
  msg.textContent = 'Running scan + AD analysis concurrently...';

  const results = document.getElementById('stream-results');
  results.style.display = 'block';
  const statusEl = document.getElementById('s-status');
  const esc = s => String(s == null ? '' : s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  const sevOf = p => p.startsWith('[CRITICAL]') ? 'critical' : p.startsWith('[HIGH]') ? 'high'
    : p.startsWith('[MEDIUM]') ? 'medium' : p.startsWith('[PATH]') ? 'path' : 'info';
  const labelOf = s => ({ critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', path: 'PATH', info: 'INFO' }[s]);
  const stripTag = p => p.replace(/^\\[(CRITICAL|HIGH|MEDIUM|PATH|INFO|REVIEW)\\]\\s*/, '');
  const pathItem = p => {
    const s = sevOf(p);
    return '<div class="path-item ' + s + '"><span class="sev-tag ' + s + '">' + labelOf(s) +
      '</span><span class="path-text">' + esc(stripTag(p)) + '</span></div>';
  };
  const finish = () => { btn.classList.remove('loading'); btn.textContent = '▶   Run Analysis'; loader.classList.remove('show'); };

  function handle(ev, d) {
    if (ev === 'scan') {
      const rows = d.hosts || [];
      document.getElementById('s-ports').textContent = rows.length;
      if (rows.length) {
        document.getElementById('s-scan-card').style.display = 'block';
        document.getElementById('s-scan-count').textContent = rows.length + ' port(s)';
        document.getElementById('s-scan').innerHTML = rows.map(r =>
          '<tr><td>' + esc(r.host) + '</td><td><span class="port-badge">' + esc(r.port) +
          '</span></td><td>' + esc(r.identifier) + '</td></tr>').join('');
      }
      statusEl.textContent = 'Scan complete. AD analysis still running…';
    } else if (ev === 'cve') {
      const lines = d.cves || [];
      document.getElementById('s-cves').textContent = lines.length;
      if (lines.length) {
        document.getElementById('s-cve-card').style.display = 'block';
        document.getElementById('s-cve-count').textContent = lines.length + ' found';
        document.getElementById('s-cve').innerHTML = lines.map(c => {
          const parts = c.split(' → ');
          return '<div class="cve-item"><span class="cve-id">' + esc(parts[1] || c) +
            '</span><span class="cve-rest">' + esc(parts[0]) + '</span></div>';
        }).join('');
      }
    } else if (ev === 'ad') {
      const paths = d.paths || [];
      let c = 0, h = 0, m = 0;
      paths.forEach(p => { const s = sevOf(p); if (s === 'critical') c++; else if (s === 'high') h++; else if (s === 'medium') m++; });
      document.getElementById('s-crit').textContent = c;
      document.getElementById('s-high').textContent = h;
      document.getElementById('s-med').textContent = m;
      if (paths.length) {
        document.getElementById('s-paths-card').style.display = 'block';
        document.getElementById('s-paths-count').textContent = paths.length + ' finding(s)';
        document.getElementById('s-paths').innerHTML = paths.map(pathItem).join('');
      }
      if (d.graph && d.graph.nodes && d.graph.nodes.length) {
        document.getElementById('s-graph-card').style.display = 'block';
        initGraph(d.graph, 's-attack-graph', 's-graph-panel', 's-owned');
      }
      statusEl.textContent = 'AD analysis complete.';
    } else if (ev === 'correlation') {
      const extra = d.findings || [];
      if (extra.length) {
        document.getElementById('s-paths-card').style.display = 'block';
        document.getElementById('s-paths').insertAdjacentHTML('beforeend', extra.map(pathItem).join(''));
      }
    } else if (ev === 'error') {
      document.getElementById('s-error-card').style.display = 'block';
      document.getElementById('s-error').textContent = d.msg || 'error';
    } else if (ev === 'done') {
      statusEl.textContent = '✓ All stages complete.';
      finish();
    }
  }

  fetch('/scan/stream', { method: 'POST', body: new FormData(document.getElementById('mainForm')) })
    .then(resp => {
      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      (function pump() {
        return reader.read().then(({ done, value }) => {
          if (done) { finish(); return; }
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf('\\n\\n')) >= 0) {
            const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
            let ev = 'message', data = '';
            chunk.split('\\n').forEach(line => {
              if (line.indexOf('event:') === 0) ev = line.slice(6).trim();
              else if (line.indexOf('data:') === 0) data += line.slice(5).trim();
            });
            if (data) { try { handle(ev, JSON.parse(data)); } catch (err) {} }
          }
          return pump();
        });
      })();
    })
    .catch(err => {
      document.getElementById('s-error-card').style.display = 'block';
      document.getElementById('s-error').textContent = 'Stream error: ' + err;
      finish();
    });
});
</script>

<!-- Cytoscape, always loaded so both the server-rendered page and the live
     /scan/stream results can draw the graph. Pinned @3.30.2; see the README's
     SRI note for hardening on an internet-connected build. -->
<script src="https://unpkg.com/cytoscape@3.30.2/dist/cytoscape.min.js"></script>
<script>
// Render the attack graph into the given containers. Used both by the server-
// rendered page (fixed ids) and by the live stream (its own s-* ids).
function initGraph(data, containerId, panelId, selectId) {
  const container = document.getElementById(containerId);
  const panel = document.getElementById(panelId);
  const sel = document.getElementById(selectId);
  if (!container || !data) return;

  const note = msg => { container.innerHTML =
    '<div style="padding:20px;color:var(--text-dim);font-size:12px;">' + msg + '</div>'; };

  // Clean fallback: no library (offline) or too large to render inline.
  if (!window.cytoscape) { note('Cytoscape could not load (offline?). See the Attack Paths list below.'); return; }
  if (data.nodes.length > 150) {
    note('Graph too large to render inline (' + data.nodes.length + ' nodes). See the Attack Paths list below.');
    return;
  }

  const css = getComputedStyle(document.documentElement);
  const C = n => css.getPropertyValue(n).trim();
  // Node colour by object type; edge colour by severity.
  const typeColor = { high_value: C('--red'), group: C('--blue'), computer: C('--amber'), user: C('--surface2') };
  const sevColor  = { critical: C('--red'), high: C('--amber'), medium: C('--blue'), info: C('--text-faint') };

  const elements = [];
  data.nodes.forEach(n => elements.push({ data: { id: n.id, label: n.label, type: n.type || 'user' } }));
  data.edges.forEach((e, i) => elements.push({ data: {
    id: 'e' + i, source: e.from, target: e.to, label: e.label,
    sev: e.severity, kind: e.kind, evidence: e.evidence || '', remediation: e.remediation || '',
  } }));

  const cy = cytoscape({
    container: container,
    elements: elements,
    style: [
      { selector: 'node', style: {
        'background-color': ele => typeColor[ele.data('type')] || C('--surface2'),
        'label': 'data(label)', 'color': C('--text'), 'font-family': 'JetBrains Mono',
        'font-size': 9, 'text-wrap': 'wrap', 'text-max-width': 90,
        'width': 18, 'height': 18, 'border-width': 1, 'border-color': C('--border2') } },
      { selector: 'node[type="high_value"]', style: { 'width': 28, 'height': 28, 'border-color': C('--red') } },
      { selector: 'edge', style: {
        'width': 1.5, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
        'line-color': ele => sevColor[ele.data('sev')] || C('--text-faint'),
        'target-arrow-color': ele => sevColor[ele.data('sev')] || C('--text-faint'),
        'label': 'data(label)', 'font-family': 'JetBrains Mono', 'font-size': 8,
        'color': C('--text-dim'), 'text-rotation': 'autorotate',
        // confirmed escalation edges solid; informational edges dashed.
        'line-style': ele => ele.data('kind') === 'info' ? 'dashed' : 'solid' } },
      { selector: '.hl',      style: { 'line-color': C('--green'), 'target-arrow-color': C('--green'), 'width': 3 } },
      { selector: 'node.hl',  style: { 'border-color': C('--green'), 'border-width': 3 } },
      { selector: '.dim',     style: { 'opacity': 0.15 } },
    ],
    layout: { name: 'cose', animate: false, nodeRepulsion: 6000, idealEdgeLength: 90 },
  });

  const esc = s => String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  cy.on('tap', 'node', evt => {
    const n = evt.target;
    panel.innerHTML = '<div style="color:var(--text);font-size:13px;margin-bottom:6px;">' + esc(n.data('label')) +
      '</div><div>Type: ' + esc(n.data('type')) + '</div>';
  });
  cy.on('tap', 'edge', evt => {
    const e = evt.target;
    panel.innerHTML =
      '<div style="color:var(--text);font-size:13px;margin-bottom:6px;">' + esc(e.data('source')) + ' &rarr; ' + esc(e.data('target')) + '</div>' +
      '<div>Relation: <b>' + esc(e.data('label')) + '</b> (' + esc(e.data('sev')) + ')</div>' +
      '<div style="margin-top:8px;">Evidence: ' + (e.data('evidence') ? esc(e.data('evidence')) : '<span style="color:var(--text-faint);">not recorded</span>') + '</div>' +
      '<div style="margin-top:8px;color:var(--green);">Fix: ' + (e.data('remediation') ? esc(e.data('remediation')) : '<span style="color:var(--text-faint);">no single-step fix (informational edge)</span>') + '</div>';
  });

  // Owned/starting principal: dim everything, then light up confirmed paths from it.
  if (sel) {
  data.nodes.map(n => n.id).sort().forEach(id => {
    const o = document.createElement('option'); o.value = id; o.textContent = id; sel.appendChild(o);
  });
  sel.addEventListener('change', () => {
    cy.elements().removeClass('hl dim');
    const start = sel.value;
    if (!start) return;
    const chains = (data.paths || []).filter(p => p[0] === start);
    cy.elements().addClass('dim');
    if (!chains.length) {
      panel.innerHTML = '<div style="color:var(--amber);">No confirmed path from ' + esc(start) + ' to a high-value target.</div>';
      return;
    }
    chains.forEach(p => {
      for (let i = 0; i < p.length; i++) {
        cy.getElementById(p[i]).removeClass('dim').addClass('hl');
        if (i > 0) {
          cy.edges().filter(e => e.data('source') === p[i - 1] && e.data('target') === p[i]).removeClass('dim').addClass('hl');
        }
      }
    });
    panel.innerHTML = '<div style="color:var(--green);">' + chains.length + ' confirmed path(s) from ' + esc(start) + ' highlighted.</div>';
  });
  }
}
</script>
{% if attack_paths %}
<script>initGraph({{ graph_payload | safe }}, 'attack-graph', 'graph-panel', 'owned-principal');</script>
{% endif %}
</body>
</html>
"""


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def severity_counts(paths):
    c = h = m = 0
    for p in paths:
        if p.startswith("[CRITICAL]"): c += 1
        elif p.startswith("[HIGH]"):   h += 1
        elif p.startswith("[MEDIUM]"): m += 1
    return c, h, m


# ─────────────────────────────────────────────────────────────────────────────
# Live streaming (Server-Sent Events): the scan→CVE chain runs concurrently with
# the AD analysis (see orchestrator.py), and each result is pushed to the browser
# as it finishes instead of waiting for the whole run. The "/" route below stays
# as the no-JS fallback that renders everything in one page.
# ─────────────────────────────────────────────────────────────────────────────
def _sse(event, data):
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


@app.route("/scan/stream", methods=["POST"])
def scan_stream():
    mode = request.form.get("mode", "zip")
    target = request.form.get("target", "").strip()

    # Build the 0-arg AD callable from the request (mirrors the home() route).
    ad_fn = None
    setup_error = None
    if mode == "zip":
        file = request.files.get("file")
        if file and file.filename:
            path = os.path.join(UPLOAD_FOLDER, secure_filename(file.filename))
            file.save(path)
            ad_fn = lambda p=path: analyze_zip_graph(p)
    elif mode == "ldap":
        dc_ip = request.form.get("dc_ip", "").strip()
        base_dn = request.form.get("base_dn", "").strip() or None
        user = request.form.get("ldap_user", "").strip()
        pw = request.form.get("ldap_pass", "")
        use_ldaps = request.form.get("use_ldaps") == "1"
        use_kerberos = request.form.get("use_kerberos") == "1"
        if dc_ip and (use_kerberos or (user and pw)):
            ad_fn = (lambda: analyze_ldap_graph(dc_ip, user, pw, base_dn,
                                                use_ldaps=use_ldaps, use_kerberos=use_kerberos))
        else:
            setup_error = ("LDAP mode needs a DC IP plus either a username and password, "
                           "or the Kerberos/GSSAPI option.")

    if not target and ad_fn is None and not setup_error:
        setup_error = "Nothing to run — enter a target IP/subnet and/or provide AD input."

    q = Queue()

    def worker():
        try:
            result = run_concurrent(target, ad_fn, lambda name, payload: q.put((name, payload)))
            # Correlate once both branches are in: remote-logon membership + open port.
            scan = result["scan"]
            ad = result["ad"]
            paths = ad[0] if (ad and ad[2]) else []
            if scan and paths:
                q.put(("correlation", remote_access_findings(paths, {r["port"] for r in scan})))
            if result["error"]:
                q.put(("error", result["error"]))
        except Exception as e:
            q.put(("error", str(e)))
        finally:
            q.put((None, None))

    def gen():
        if setup_error:
            yield _sse("error", {"msg": setup_error})
            yield _sse("done", {})
            return
        threading.Thread(target=worker, daemon=True).start()
        yield _sse("status", {"msg": "running"})
        while True:
            name, payload = q.get()
            if name is None:
                yield _sse("done", {})
                break
            if name == "scan":
                yield _sse("scan", {"hosts": payload})
            elif name == "cve":
                yield _sse("cve", {"cves": payload})
            elif name == "ad":
                if payload and payload[2]:
                    yield _sse("ad", {"paths": payload[0], "graph": payload[1]})
                else:
                    yield _sse("ad", {"paths": [], "graph": None})
                    yield _sse("error", {"msg": "AD analysis failed — check the input or credentials."})
            elif name == "scan_error":
                yield _sse("error", {"msg": "Scan error: " + str(payload)})
            elif name == "correlation":
                yield _sse("correlation", {"findings": payload})
            elif name == "error":
                yield _sse("error", {"msg": str(payload)})

    return Response(stream_with_context(gen()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ─────────────────────────────────────────────────────────────────────────────
# Route
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/", methods=["GET", "POST"])
def home():
    scan_results = []
    cve_results  = []
    attack_paths = []
    attack_graph = None            # Task 2: vis-network node/edge dict
    error        = None
    any_results  = False

    # Form echo-back values (repopulate fields after POST)
    form_target    = ""
    form_dc_ip     = ""
    form_base_dn   = ""
    form_ldap_user = ""
    form_mode      = "zip"
    form_use_ldaps = False         # Task 3: LDAPS checkbox state (for echo-back)
    form_use_kerberos = False      # GSSAPI checkbox state (for echo-back)

    if request.method == "POST":
        form_mode      = request.form.get("mode", "zip")
        form_target    = request.form.get("target", "").strip()
        form_dc_ip     = request.form.get("dc_ip", "").strip()
        form_base_dn   = request.form.get("base_dn", "").strip() or None
        form_ldap_user = request.form.get("ldap_user", "").strip()
        # Unchecked checkboxes aren't submitted at all, so absence == False
        # == plaintext 389, which is exactly the pre-existing default.
        form_use_ldaps = request.form.get("use_ldaps") == "1"
        form_use_kerberos = request.form.get("use_kerberos") == "1"

        # ── Network scan ──────────────────────────────────────────
        if form_target:
            try:
                scan_results = run_scan(form_target)
                # Task 1: look up CVEs for every discovered port concurrently
                # (one aiohttp session + asyncio.gather) instead of a blocking
                # per-port loop. Results come back aligned 1:1 with scan_results.
                all_vulns = search_cves_batch(scan_results)
                for r, vulns in zip(scan_results, all_vulns):
                    for v in vulns:
                        cve_results.append(
                            f"{r['host']} | {r['identifier']} → {v['cve']} ({v['severity']})"
                        )
            except Exception as e:
                error = f"Scan error: {e}"

        # ── AD analysis ───────────────────────────────────────────
        if form_mode == "zip":
            file = request.files.get("file")
            if file and file.filename:
                # file.filename is attacker-controlled and NOT sanitized by Flask.
                # secure_filename() strips path separators and "..", so a crafted
                # multipart filename like "../../x" can't write outside UPLOAD_FOLDER
                # — this closes the same traversal class as the zip-slip fix, one
                # layer earlier (before extraction even runs).
                path = os.path.join(UPLOAD_FOLDER, secure_filename(file.filename))
                file.save(path)
                # Task 2: *_graph variant also returns the vis-network JSON.
                paths, graph_json, ok = analyze_zip_graph(path)
                if not ok:
                    error = "Failed to parse ZIP — check the file is a valid SharpHound export."
                else:
                    attack_paths = paths
                    attack_graph = graph_json

        elif form_mode == "ldap":
            ldap_pass = request.form.get("ldap_pass", "")
            # Kerberos binds from the ticket cache, so a password isn't required then.
            creds_ok = form_dc_ip and (form_use_kerberos or (form_ldap_user and ldap_pass))
            if creds_ok:
                # Task 2: *_graph variant also returns the vis-network JSON.
                # Task 3: forward the LDAPS flag; GSSAPI forwards use_kerberos.
                paths, graph_json, ok = analyze_ldap_graph(
                    form_dc_ip, form_ldap_user, ldap_pass, form_base_dn,
                    use_ldaps=form_use_ldaps, use_kerberos=form_use_kerberos,
                )
                if not ok:
                    port = "636 (LDAPS)" if form_use_ldaps else "389"
                    if form_use_kerberos:
                        error = ("Kerberos LDAP bind failed. Run `kinit` first, use the DC FQDN "
                                 "(not its IP), and install the gssapi stack "
                                 "(pip install 'ldap3[kerberos]').")
                    else:
                        error = (
                            "LDAP connection / authentication failed. "
                            f"Check the DC IP, credentials, and that port {port} is reachable."
                        )
                else:
                    attack_paths = paths
                    attack_graph = graph_json
            else:
                error = ("LDAP mode requires DC IP plus either a username and password, "
                         "or the Kerberos/GSSAPI option (DC FQDN, kinit done).")

        # Modern AD: remote-logon group membership + an open WinRM/RDP port.
        if scan_results and attack_paths:
            attack_paths = attack_paths + remote_access_findings(
                attack_paths, {r["port"] for r in scan_results})

        any_results = bool(scan_results or attack_paths or cve_results or error)

    critical_count, high_count, medium_count = severity_counts(attack_paths)

    # Task 2: serialize the graph for safe embedding in a <script> tag. Escaping
    # <, >, & as \uXXXX stops a node name (e.g. one containing "</script>") from
    # breaking out of the tag — same trick Flask's |tojson filter uses.
    if attack_graph:
        graph_payload = (
            json.dumps(attack_graph)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )
    else:
        graph_payload = "null"

    return render_template_string(
        HTML,
        scan_results=scan_results,
        cve_results=cve_results,
        attack_paths=attack_paths,
        error=error,
        any_results=any_results,
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        form_target=form_target,
        form_dc_ip=form_dc_ip,
        form_base_dn=form_base_dn or "",
        form_ldap_user=form_ldap_user,
        form_mode=form_mode,
        graph_payload=graph_payload,
        form_use_ldaps=form_use_ldaps,
        form_use_kerberos=form_use_kerberos,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
def open_browser():
    webbrowser.open("http://localhost:5000")


if __name__ == "__main__":
    threading.Timer(1, open_browser).start()
    app.run(debug=False, use_reloader=False)
