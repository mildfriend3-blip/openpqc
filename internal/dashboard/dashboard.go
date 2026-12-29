package dashboard

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"

	"github.com/openpqc/openpqc/internal/contracts"
)

type EvidenceView struct {
	KeyIDs    []string                        `json:"keyIds"`
	Statement *contracts.InTotoStatement      `json:"statement,omitempty"`
}

type Data struct {
	GeneratedAt string                       `json:"generatedAt"`
	CBOM        *contracts.CBOM              `json:"cbom,omitempty"`
	Probe       *contracts.ProbeReport       `json:"probe,omitempty"`
	Policy      *contracts.PolicyOutput      `json:"policy,omitempty"`
	Evidence    *EvidenceView                `json:"evidence,omitempty"`
	Conformance *contracts.ConformanceReport `json:"conformance,omitempty"`
	Bench       *contracts.BenchReport       `json:"bench,omitempty"`
	Portfolio   *contracts.PortfolioReport   `json:"portfolio,omitempty"`
	RiskCounts  map[string]int               `json:"riskCounts"`
}

// LoadFromDir loads OpenPQC artifacts from dir (cbom.json, probe.json, policy.json, evidence.dsse.json, conformance.json, bench.json, portfolio.json).
func LoadFromDir(dir string) Data {
	d := Data{
		GeneratedAt: contracts.NowRFC3339(),
		RiskCounts:  map[string]int{},
	}
	var cbom contracts.CBOM
	if err := contracts.ReadJSONFile(filepath.Join(dir, "cbom.json"), &cbom); err == nil {
		d.CBOM = &cbom
		for _, c := range cbom.Components {
			r := contracts.GetProperty(c.Properties, "openpqc:quantumRisk")
			if r == "" {
				r = "unknown"
			}
			d.RiskCounts[r]++
		}
	}
	var pr contracts.ProbeReport
	if err := contracts.ReadJSONFile(filepath.Join(dir, "probe.json"), &pr); err == nil {
		d.Probe = &pr
	}
	var pol contracts.PolicyOutput
	if err := contracts.ReadJSONFile(filepath.Join(dir, "policy.json"), &pol); err == nil {
		d.Policy = &pol
	}
	var env contracts.DSSEEnvelope
	if err := contracts.ReadJSONFile(filepath.Join(dir, "evidence.dsse.json"), &env); err == nil {
		ev := &EvidenceView{}
		for _, s := range env.Signatures {
			ev.KeyIDs = append(ev.KeyIDs, s.KeyID)
		}
		if raw, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
			var stmt contracts.InTotoStatement
			if err := json.Unmarshal(raw, &stmt); err == nil {
				ev.Statement = &stmt
			}
		}
		d.Evidence = ev
	}
	var cf contracts.ConformanceReport
	if err := contracts.ReadJSONFile(filepath.Join(dir, "conformance.json"), &cf); err == nil {
		d.Conformance = &cf
	}
	var br contracts.BenchReport
	if err := contracts.ReadJSONFile(filepath.Join(dir, "bench.json"), &br); err == nil {
		d.Bench = &br
	}
	var pf contracts.PortfolioReport
	if err := contracts.ReadJSONFile(filepath.Join(dir, "portfolio.json"), &pf); err == nil {
		d.Portfolio = &pf
	}
	return d
}

// RenderHTML produces a self-contained, zero-CDN, air-gap-safe interactive dashboard HTML page.
func RenderHTML(d Data) (string, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	tpl := template.Must(template.New("dash").Parse(dashboardTemplate))
	var outFile bytesBuf
	if err := tpl.Execute(&outFile, struct{ DataJSON template.JS }{DataJSON: template.JS(raw)}); err != nil {
		return "", err
	}
	return string(outFile), nil
}

type bytesBuf []byte

func (b *bytesBuf) Write(p []byte) (int, error) {
	*b = append(*b, p...)
	return len(p), nil
}

// WriteStaticHTML renders dashboard.html directly into outPath.
func WriteStaticHTML(artifactDir, outPath string) error {
	htmlStr, err := RenderHTML(LoadFromDir(artifactDir))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outPath, []byte(htmlStr), 0o644)
}

// NewMux serves the live dashboard + /api/data JSON endpoint.
func NewMux(artifactDir string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(LoadFromDir(artifactDir))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		htmlStr, err := RenderHTML(LoadFromDir(artifactDir))
		if err != nil {
			http.Error(w, fmt.Sprintf("render error: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(htmlStr))
	})
	return mux
}

const dashboardTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>OpenPQC — Post-Quantum Migration Dashboard</title>
<style>
  :root{--bg:#0b0f17;--card:#121826;--line:#233047;--text:#e6edf7;--muted:#8fa0b8;--accent:#4f8cff;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--hyb:#38bdf8}
  *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
  header{padding:1.25rem 2rem;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;background:#0e1420}
  header h1{margin:0;font-size:1.25rem} header small{color:var(--muted)}
  main{max-width:1280px;margin:0 auto;padding:1.5rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:1.5rem}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1.1rem}
  .kpi{font-size:1.85rem;font-weight:700;margin:.25rem 0} .label{font-size:.8rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
  .tabs{display:flex;gap:.5rem;margin-bottom:1rem;flex-wrap:wrap}
  .tab{padding:.5rem .9rem;border:1px solid var(--line);background:var(--card);color:var(--text);border-radius:8px;cursor:pointer;font-size:.88rem}
  .tab.active{background:var(--accent);border-color:var(--accent)}
  table{width:100%;border-collapse:collapse;font-size:.88rem} th,td{padding:.55rem .65rem;border-bottom:1px solid var(--line);text-align:left}
  th{color:var(--muted);font-weight:600;background:#0f1624;position:sticky;top:0}
  .pill{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.75rem;font-weight:600}
  .critical,.error,.fail{background:rgba(239,68,68,.18);color:#fca5a5}
  .high,.warning,.waived{background:rgba(245,158,11,.18);color:#fcd34d}
  .hybrid{background:rgba(56,189,248,.18);color:#7dd3fc}
  .safe,.pass{background:rgba(34,197,94,.18);color:#86efac}
  .medium,.info,.unknown{background:rgba(143,160,184,.18);color:#cbd5e1}
  .panel{display:none}.panel.active{display:block}
  input[type=search]{background:#0b101b;border:1px solid var(--line);color:var(--text);padding:.45rem .75rem;border-radius:8px;width:280px;margin-bottom:.75rem}
  .bar{display:flex;height:14px;border-radius:8px;overflow:hidden;margin-top:.5rem;background:#0b101b}
</style>
</head>
<body>
<header>
  <div><h1>OpenPQC — Migration Command Center</h1><small id="meta">Offline air-gap-safe dashboard</small></div>
  <div id="decisionBadge"></div>
</header>
<main>
  <div class="grid" id="kpis"></div>
  <div class="card" style="margin-bottom:1.25rem">
    <div class="label">Quantum Risk Distribution (CycloneDX 1.6 CBOM)</div>
    <div class="bar" id="riskBar"></div>
    <div id="riskLegend" style="margin-top:.5rem;font-size:.82rem;color:var(--muted)"></div>
  </div>
  <div class="tabs">
    <button class="tab active" onclick="showTab('cbom',this)">CBOM Inventory</button>
    <button class="tab" onclick="showTab('probe',this)">Runtime Probe</button>
    <button class="tab" onclick="showTab('policy',this)">Policy Findings</button>
    <button class="tab" onclick="showTab('plan',this)">Migration Roadmap</button>
    <button class="tab" onclick="showTab('evidence',this)">Evidence &amp; Graph</button>
    <button class="tab" onclick="showTab('conform',this)">Conformance Lab</button>
    <button class="tab" onclick="showTab('bench',this)">PQC-MigBench</button>
    <button class="tab" onclick="showTab('portfolio',this)">Fleet Portfolio</button>
  </div>
  <section id="cbom" class="panel active card">
    <input type="search" id="cbomSearch" placeholder="Filter algorithms, files, owners..." oninput="renderCBOM()">
    <div style="overflow:auto;max-height:520px"><table><thead><tr><th>Ref</th><th>Algorithm</th><th>Risk</th><th>Source</th><th>Location</th><th>Owner</th><th>Remediation</th></tr></thead><tbody id="cbomBody"></tbody></table></div>
  </section>
  <section id="probe" class="panel card">
    <div style="overflow:auto;max-height:520px"><table><thead><tr><th>Target</th><th>Protocol</th><th>Reachable</th><th>Negotiated / Version</th><th>Hybrid PQC</th><th>Downgrade</th><th>Risk</th><th>Detail / Remediation</th></tr></thead><tbody id="probeBody"></tbody></table></div>
  </section>
  <section id="policy" class="panel card">
    <div style="overflow:auto;max-height:520px"><table><thead><tr><th>Rule</th><th>Severity</th><th>Algorithm</th><th>Location</th><th>Deadline</th><th>Waived</th><th>Message</th></tr></thead><tbody id="policyBody"></tbody></table></div>
  </section>
  <section id="plan" class="panel card">
    <table><thead><tr><th>Priority</th><th>Algorithm</th><th>Severity</th><th>Count</th><th>Deadline</th><th>Action</th></tr></thead><tbody id="planBody"></tbody></table>
  </section>
  <section id="evidence" class="panel card"><div id="evidenceBody"></div></section>
  <section id="conform" class="panel card">
    <table><thead><tr><th>ID</th><th>Suite</th><th>Category</th><th>Test</th><th>Status</th><th>Duration</th><th>Detail</th></tr></thead><tbody id="conformBody"></tbody></table>
  </section>
  <section id="bench" class="panel card"><div id="benchBody"></div></section>
  <section id="portfolio" class="panel card"><div id="portfolioBody"></div></section>
</main>
<script>
const D = {{.DataJSON}};
const esc = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const prop = (c,k) => ((c.properties||[]).find(p=>p.name===k)||{}).value||'';
function showTab(id,btn){document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));document.getElementById(id).classList.add('active');btn.classList.add('active');}

const kpis = [];
const totalAssets = D.cbom ? (D.cbom.components||[]).length : 0;
kpis.push(['CBOM Assets', totalAssets, 'CycloneDX 1.6']);
if (D.policy) {
  kpis.push(['Risk Score', D.policy.riskScore.toFixed(1) + ' / 100', D.policy.profile]);
  kpis.push(['Blocking Errors', D.policy.summary.blockingErrors, D.policy.summary.warnings + ' warnings, ' + D.policy.summary.waivedCount + ' waived']);
  document.getElementById('decisionBadge').innerHTML = '<span class="pill '+esc(D.policy.decision)+'">'+esc(D.policy.decision.toUpperCase())+'</span>';
}
if (D.probe) {
  const res = D.probe.results||[];
  const hyb = res.filter(r=>r.pqcHybridSupported).length;
  kpis.push(['Probed Endpoints', res.length, hyb + ' hybrid PQC active']);
}
if (D.conformance) kpis.push(['Conformance', D.conformance.summary.passed + '/' + D.conformance.summary.total, 'ML-KEM · TLS · SSH · Policy']);
if (D.bench) kpis.push(['PQC-MigBench F1', D.bench.metrics.f1.toFixed(3), 'P='+D.bench.metrics.precision.toFixed(3)+' R='+D.bench.metrics.recall.toFixed(3)+' ('+D.bench.metrics.scanDurationMs+'ms)']);
if (D.portfolio) kpis.push(['Fleet Readiness', D.portfolio.readinessPercent.toFixed(1)+'%', D.portfolio.serviceCount + ' services ('+D.portfolio.failCount+' fail)']);
document.getElementById('kpis').innerHTML = kpis.map(([l,v,s])=>'<div class="card"><div class="label">'+esc(l)+'</div><div class="kpi">'+esc(v)+'</div><div style="font-size:.82rem;color:var(--muted)">'+esc(s)+'</div></div>').join('');
document.getElementById('meta').textContent = 'Generated ' + D.generatedAt + ' · Zero telemetry · Offline ready';

const riskColors = {critical:'#ef4444',high:'#f59e0b',medium:'#94a3b8',hybrid:'#38bdf8',safe:'#22c55e',unknown:'#475569'};
const order = ['critical','high','medium','hybrid','safe','unknown'];
const sum = Object.values(D.riskCounts||{}).reduce((a,b)=>a+b,0)||1;
document.getElementById('riskBar').innerHTML = order.map(k=>{const v=(D.riskCounts||{})[k]||0;return v?'<div title="'+k+': '+v+'" style="width:'+(v*100/sum)+'%;background:'+riskColors[k]+'"></div>':'';}).join('');
document.getElementById('riskLegend').innerHTML = order.map(k=>{const v=(D.riskCounts||{})[k]||0;return v?'<span style="margin-right:1rem">● <span style="color:'+riskColors[k]+'">'+k+'</span>: '+v+'</span>':'';}).join('');

function renderCBOM(){
  const q = (document.getElementById('cbomSearch').value||'').toLowerCase();
  const rows = ((D.cbom&&D.cbom.components)||[]).filter(c=>!q||JSON.stringify(c).toLowerCase().includes(q));
  document.getElementById('cbomBody').innerHTML = rows.map(c=>{
    const occ = (c.evidence&&c.evidence.occurrences&&c.evidence.occurrences[0])||{};
    const r = prop(c,'openpqc:quantumRisk');
    return '<tr><td><code>'+esc(c['bom-ref'])+'</code></td><td>'+esc(c.name)+'</td><td><span class="pill '+esc(r)+'">'+esc(r)+'</span></td><td>'+esc(prop(c,'openpqc:source'))+'</td><td><code>'+esc(occ.location)+(occ.line?':'+occ.line:'')+'</code></td><td>'+esc(prop(c,'openpqc:owner'))+'</td><td>'+esc(prop(c,'openpqc:remediation'))+'</td></tr>';
  }).join('');
}
renderCBOM();
document.getElementById('probeBody').innerHTML = ((D.probe&&D.probe.results)||[]).map(r=>'<tr><td><code>'+esc(r.target)+'</code></td><td>'+esc(r.protocol)+'</td><td>'+(r.reachable?'yes':'no')+'</td><td><code>'+esc(r.tlsVersion||'')+' '+esc(r.negotiatedGroup||(r.sshKexAlgorithms||[]).join(','))+'</code></td><td>'+(r.pqcHybridSupported?'<span class="pill safe">yes</span>':'no')+'</td><td>'+(r.downgradeRisk?'<span class="pill high">yes</span>':'no')+'</td><td><span class="pill '+esc(r.quantumRisk)+'">'+esc(r.quantumRisk)+'</span></td><td>'+esc(r.error||r.certWarning||r.remediation)+'</td></tr>').join('') || '<tr><td colspan="8" style="color:var(--muted)">No probe.json loaded in artifact directory.</td></tr>';
document.getElementById('policyBody').innerHTML = ((D.policy&&D.policy.findings)||[]).map(f=>'<tr><td><code>'+esc(f.ruleId)+'</code></td><td><span class="pill '+esc(f.severity)+'">'+esc(f.severity)+'</span></td><td>'+esc(f.algorithm)+'</td><td><code>'+esc(f.location)+'</code></td><td>'+esc(f.deadline)+'</td><td>'+(f.waived?esc(f.waiverId):'—')+'</td><td>'+esc(f.message)+'</td></tr>').join('');
document.getElementById('planBody').innerHTML = ((D.policy&&D.policy.migrationPlan)||[]).map(s=>'<tr><td>P'+s.priority+'</td><td><code>'+esc(s.algorithm)+'</code></td><td><span class="pill '+esc(s.severity)+'">'+esc(s.severity)+'</span></td><td>'+s.count+'</td><td>'+esc(s.deadline)+'</td><td>'+esc(s.action)+'</td></tr>').join('');
if (D.evidence && D.evidence.statement) {
  const st = D.evidence.statement, pr = st.predicate, g = pr.evidenceGraph||{};
  document.getElementById('evidenceBody').innerHTML = '<p><strong>Key IDs:</strong> <code>'+esc((D.evidence.keyIds||[]).join(', '))+'</code> · <strong>Profile:</strong> <code>'+esc(pr.policyProfile)+'@'+esc(pr.policyVersion)+'</code> · <strong>CBOM SHA-256:</strong> <code>'+esc(pr.cbomHash)+'</code></p><p><strong>Approvals:</strong> '+esc((pr.approvals||[]).join(', ')||'none')+'</p><table><thead><tr><th>From</th><th>Relation</th><th>To</th></tr></thead><tbody>'+(g.edges||[]).map(e=>'<tr><td><code>'+esc(e.from)+'</code></td><td>'+esc(e.relation)+'</td><td><code>'+esc(e.to)+'</code></td></tr>').join('')+'</tbody></table>';
} else {
  document.getElementById('evidenceBody').innerHTML = '<p style="color:var(--muted)">No evidence.dsse.json loaded in artifact directory.</p>';
}
document.getElementById('conformBody').innerHTML = ((D.conformance&&D.conformance.tests)||[]).map(t=>'<tr><td><code>'+esc(t.id)+'</code></td><td>'+esc(t.suite)+'</td><td>'+esc(t.category)+'</td><td>'+esc(t.name)+'</td><td><span class="pill '+(t.passed?'pass':'fail')+'">'+(t.passed?'PASS':'FAIL')+'</span></td><td>'+esc(t.duration)+'</td><td>'+esc(t.detail)+'</td></tr>').join('');
if (D.bench) {
  const m = D.bench.metrics;
  document.getElementById('benchBody').innerHTML = '<p><strong>Corpus:</strong> <code>'+esc(D.bench.corpusPath)+'</code></p><p>Ground truth: <b>'+m.groundTruthItems+'</b> · TP: <b>'+m.truePositives+'</b> · FP: <b>'+m.falsePositives+'</b> · FN: <b>'+m.falseNegatives+'</b> · FPR: <b>'+m.falsePositiveRate+'</b> · Downgrade detected: <b>'+m.downgradeDetected+'</b> · Tamper rejected: <b>'+m.tamperRejectedCount+'/'+m.tamperTotalCount+'</b> · Scan: <b>'+m.scanDurationMs+'ms</b></p>';
} else {
  document.getElementById('benchBody').innerHTML = '<p style="color:var(--muted)">No bench.json loaded in artifact directory.</p>';
}
if (D.portfolio) {
  const pf = D.portfolio;
  document.getElementById('portfolioBody').innerHTML = '<p><strong>Services:</strong> '+pf.serviceCount+' (Pass: '+pf.passCount+', Waived: '+pf.waivedCount+', Fail: '+pf.failCount+') · <strong>Readiness:</strong> '+pf.readinessPercent+'%</p><table><thead><tr><th>Service</th><th>Profile</th><th>Decision</th><th>Risk</th><th>Blocking</th><th>Warnings</th></tr></thead><tbody>'+(pf.services||[]).map(s=>'<tr><td><code>'+esc(s.service)+'</code></td><td>'+esc(s.profile)+'</td><td><span class="pill '+esc(s.decision)+'">'+esc(s.decision)+'</span></td><td>'+s.riskScore.toFixed(1)+'</td><td>'+s.blockingErrors+'</td><td>'+s.warnings+'</td></tr>').join('')+'</tbody></table>';
} else {
  document.getElementById('portfolioBody').innerHTML = '<p style="color:var(--muted)">No portfolio.json loaded in artifact directory (generate with <code>openpqc portfolio</code>).</p>';
}
</script>
</body>
</html>
`
