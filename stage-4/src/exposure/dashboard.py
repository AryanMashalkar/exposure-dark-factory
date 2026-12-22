"""Operations dashboard: one self-contained page (no external requests)."""

HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure - Operations dashboard</title>
<style>
:root{--bg:#f4f6fa;--panel:#fff;--ink:#16202e;--muted:#5b6778;--line:#dfe4ec;--brand:#1f4fd8;--brand-ink:#fff;
--open:#2563a8;--open-bg:#e4effb;--overdue:#a15c00;--overdue-bg:#fdf0d9;--exploited:#a3182b;--exploited-bg:#fbe3e6;
--ok-bg:#e5f5ec;--ok:#14663a;--radius:10px}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{background:var(--ink);color:#fff;padding:16px 24px;display:flex;flex-wrap:wrap;gap:8px 24px;align-items:baseline}
header h1{margin:0;font-size:20px;letter-spacing:.2px}
header p{margin:0;color:#b9c3d3;font-size:13px}
main{max-width:1200px;margin:0 auto;padding:20px 24px 48px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;margin-bottom:18px}
.auth{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}
.auth label{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted);flex:1 1 280px}
input[type=text],select{font:inherit;padding:9px 11px;border:1px solid #b7c0cf;border-radius:8px;background:#fff;color:var(--ink);min-width:0}
input[type=text]:focus,select:focus,button:focus-visible{outline:3px solid #9db8ff;outline-offset:1px}
button{font:inherit;font-weight:600;padding:9px 16px;border-radius:8px;border:1px solid var(--brand);background:var(--brand);color:var(--brand-ink);cursor:pointer}
button.secondary{background:#fff;color:var(--brand)}
button:disabled{opacity:.55;cursor:progress}
.error{margin-top:12px;padding:10px 12px;border-radius:8px;background:var(--exploited-bg);color:var(--exploited);border:1px solid #efb4bd}
.status{margin-top:10px;color:var(--muted);font-size:13px;min-height:18px}
.cards{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px}
.card .k{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.card .v{font-size:26px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:12px}
.toolbar label{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:13px}
.tablewrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:560px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);font-variant-numeric:tabular-nums}
th{font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);background:#fafbfd}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700}
.badge.open{background:var(--open-bg);color:var(--open)}
.badge.overdue{background:var(--overdue-bg);color:var(--overdue)}
.badge.exploited{background:var(--exploited-bg);color:var(--exploited)}
.empty{padding:22px;text-align:center;color:var(--muted)}
[hidden]{display:none!important}
@media (max-width:900px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:520px){.cards{grid-template-columns:1fr}main{padding:14px}}
</style>
</head>
<body>
<header><h1>Exposure</h1><p>Operations dashboard: what runs, what is exposed, what to patch</p></header>
<main>
<section class="panel" aria-label="Access">
  <div class="auth">
    <label>Ops token
      <input type="text" id="token" data-testid="dashboard-token" autocomplete="off" spellcheck="false" placeholder="Paste the ops token">
    </label>
    <button type="button" id="open" data-testid="dashboard-open">Open</button>
    <button type="button" id="refresh" class="secondary" data-testid="dashboard-refresh">Refresh</button>
  </div>
  <div id="error" class="error" role="alert" data-testid="dashboard-error" hidden></div>
  <div id="status" class="status" role="status" aria-live="polite"></div>
</section>
<section id="fleet" hidden aria-label="Fleet">
  <div class="cards">
    <div class="card"><div class="k">Day</div><div class="v" id="s-day" data-testid="summary-day"></div></div>
    <div class="card"><div class="k">Open exposures</div><div class="v" id="s-open" data-testid="summary-open-exposures"></div></div>
    <div class="card"><div class="k">Overdue</div><div class="v" id="s-over" data-testid="summary-overdue"></div></div>
    <div class="card"><div class="k">Exploited open</div><div class="v" id="s-expl" data-testid="summary-exploited-open"></div></div>
    <div class="card"><div class="k">Risk</div><div class="v" id="s-risk" data-testid="summary-risk"></div></div>
  </div>
  <div class="panel">
    <div class="toolbar">
      <strong>Open exposures (first 50)</strong>
      <label>Ecosystem
        <select id="eco" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </label>
    </div>
    <div class="tablewrap">
      <table>
        <thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
        <tbody id="rows" data-testid="exposures"></tbody>
      </table>
    </div>
    <div id="empty" class="empty" hidden>No open exposures for this selection.</div>
  </div>
</section>
</main>
<script>
(function(){
  "use strict";
  var $ = function(id){ return document.getElementById(id); };
  var seq = 0, token = null;

  function parse(text){
    // keep integers of 16+ digits exact by reading them as strings
    return JSON.parse(text.replace(/([:\[,]\s*)(-?\d{16,})(?=\s*[,}\]])/g, '$1"$2"'));
  }
  function showError(msg){
    $("fleet").hidden = true;
    $("rows").textContent = "";
    ["s-day","s-open","s-over","s-expl","s-risk"].forEach(function(i){ $(i).textContent = ""; });
    $("error").textContent = msg;
    $("error").hidden = false;
    $("status").textContent = "";
  }
  function cell(tr, text, testid){
    var td = document.createElement("td");
    td.textContent = text;
    if (testid) td.setAttribute("data-testid", testid);
    tr.appendChild(td);
    return td;
  }
  function render(summary, exps){
    $("s-day").textContent = String(summary.day);
    $("s-open").textContent = String(summary.open_exposures);
    $("s-over").textContent = String(summary.overdue);
    $("s-expl").textContent = String(summary.exploited_open);
    $("s-risk").textContent = String(summary.risk);
    var body = $("rows");
    body.textContent = "";
    exps.exposures.slice(0, 50).forEach(function(e){
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      cell(tr, e.deployment_id);
      cell(tr, e.advisory_id);
      cell(tr, e.ecosystem + " " + e.package, id + "-package");
      cell(tr, e.version, id + "-version");
      cell(tr, String(e.fix_by), id + "-due");
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      var td = cell(tr, "", null);
      var b = document.createElement("span");
      b.className = "badge " + state;
      b.textContent = state;
      b.setAttribute("data-testid", id + "-state");
      td.appendChild(b);
      body.appendChild(tr);
    });
    $("empty").hidden = exps.exposures.length > 0;
    $("error").hidden = true;
    $("fleet").hidden = false;
    $("status").textContent = "Updated.";
  }
  function load(){
    var my = ++seq;
    var eco = $("eco").value;
    var headers = {"Authorization": "Bearer " + token};
    var q = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");
    $("status").textContent = "Loading...";
    Promise.all([fetch("/summary", {headers: headers}), fetch(q, {headers: headers})]).then(function(rs){
      return Promise.all(rs.map(function(r){ return r.text().then(function(t){ return {ok: r.ok, status: r.status, text: t}; }); }));
    }).then(function(rs){
      if (my !== seq) return;
      var bad = rs.filter(function(r){ return !r.ok; })[0];
      if (bad){
        showError(bad.status === 401 ? "The token was not recognised (401)." :
                  bad.status === 403 ? "This token may not read the fleet; use the ops token (403)." :
                  "The service answered with an error (" + bad.status + ").");
        return;
      }
      render(parse(rs[0].text), parse(rs[1].text));
    }).catch(function(){
      if (my !== seq) return;
      showError("Could not reach the service.");
    });
  }
  $("open").addEventListener("click", function(){ token = $("token").value; load(); });
  $("refresh").addEventListener("click", function(){ if (token === null) token = $("token").value; load(); });
  $("eco").addEventListener("change", function(){ if (token === null) token = $("token").value; load(); });
})();
</script>
</body>
</html>
"""
