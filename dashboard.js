'use strict';

/* ── HELPERS ── */
const $ = id => document.getElementById(id);
const setText = (id, v) => { const e=$(id); if(e) e.textContent = v; };
const show = id => $(id) && $(id).classList.remove('hidden');
const hide = id => $(id) && $(id).classList.add('hidden');
const numFmt = n => n >= 1e6 ? (n/1e6).toFixed(1)+'M' : n >= 1e3 ? (n/1e3).toFixed(1)+'K' : String(n);

/* ── SOCKET ── */
const socket = io({ transports: ['websocket','polling'] });

socket.on('connect', () => {
  setText('conn-status', 'Connected');
  addLog('INFO', 'Connected to defender');
});
socket.on('disconnect', () => {
  setText('conn-status', 'Disconnected');
  addLog('ERROR', 'Lost connection to defender');
});

/* ── STATE ── */
let synThreshold = 100;
let threats      = {};
let underAttack  = false;

/* ── CHART ── */
const POINTS = 60;
const chartData = {
  labels: [],
  datasets: [
    { label:'SYN pkt/s',    data:[], borderColor:'#ff4757', backgroundColor:'rgba(255,71,87,0.07)', fill:true,  borderWidth:2, tension:0.3, pointRadius:0 },
    { label:'Unique IPs',   data:[], borderColor:'#ffa502',                                          fill:false, borderWidth:1.5, tension:0.3, pointRadius:0 },
    { label:'Threshold',    data:[], borderColor:'rgba(255,71,87,0.3)', borderDash:[6,4],             fill:false, borderWidth:1,   pointRadius:0 },
  ]
};

const chart = new Chart($('synChart'), {
  type: 'line',
  data: chartData,
  options: {
    responsive:true, maintainAspectRatio:false, animation:false,
    plugins: {
      legend: { display:false },
      tooltip: {
        backgroundColor:'#1c2333', borderColor:'#252e42', borderWidth:1,
        titleColor:'#5a6a82', bodyColor:'#c9d1e0',
        titleFont:{family:'JetBrains Mono',size:10},
        bodyFont: {family:'JetBrains Mono',size:10},
      }
    },
    scales: {
      x: { ticks:{color:'#5a6a82',font:{size:9},maxTicksLimit:6}, grid:{color:'rgba(37,46,66,0.8)'} },
      y: { ticks:{color:'#5a6a82',font:{size:9}}, grid:{color:'rgba(37,46,66,0.8)'}, beginAtZero:true },
    }
  }
});

function pushChart(synRate, uniqueIps) {
  const ts = new Date().toLocaleTimeString('en-GB',{hour12:false});
  chartData.labels.push(ts);
  if(chartData.labels.length > POINTS) chartData.labels.shift();
  chartData.datasets[0].data.push(synRate);
  chartData.datasets[1].data.push(uniqueIps);
  chartData.datasets[2].data.push(synThreshold);
  chartData.datasets.forEach(d => { if(d.data.length > POINTS) d.data.shift(); });
  chart.update('none');
  setText('chart-rate', synRate.toFixed(0)+'/s');
}

/* ── SOCKET EVENTS ── */
socket.on('stats', d => {
  setText('kpi-pkts-val',    numFmt(d.pkts));
  setText('kpi-syn-total',   `SYN: ${numFmt(d.syn_pkts)}`);
  setText('kpi-blocked-val', d.blocked);
  setText('kpi-fw-sub',      `Firewall rules: ${d.fw}`);
  setText('kpi-peak-val',    d.peak);
  setText('uptime-val',      fmtUptime(d.uptime));

  // Update model status box
  if(d.model_status) renderModelStatus(d.model_status);

  // KPI card state
  setKpiState('kpi-blocked', d.blocked > 0 ? 'danger' : '');
  setKpiState('kpi-peak',    d.peak > synThreshold*0.5 ? 'warn' : '');
});

socket.on('syn', d => {
  const rate   = d.rate   || 0;
  const unique = d.unique || 0;

  setText('kpi-syn-val',    rate.toFixed(0));
  setText('kpi-unique-val', unique);
  setText('kpi-syn-sub',    rate > 0 ? `${rate.toFixed(0)}/s active` : 'No traffic');

  pushChart(rate, unique);

  if(d.attack && !underAttack) {
    enterAttackMode(rate, unique);
  } else if(!d.attack && underAttack) {
    exitAttackMode();
  }

  if(d.attack) {
    setText('ov-rate',  rate.toFixed(0)+' pkt/s');
    setText('ov-sub',   unique+' spoofed source IPs detected');
    setText('alert-rate', rate.toFixed(0)+' pkt/s');
    setText('alert-ips',  unique+' spoofed IPs');
  }

  // KPI card colour
  setKpiState('kpi-syn',    rate > synThreshold ? 'danger' : rate > synThreshold*0.5 ? 'warn' : '');
  setKpiState('kpi-unique', unique > 50 ? 'warn' : '');
});

socket.on('threat', d => {
  // FIX: SYN FLOOD always uses one fixed key — prevents duplicate entries
  // from thousands of spoofed source IPs each creating their own threat card.
  // HTTP FLOOD uses ip as key (real per-IP tracking).
  const key = d.type === 'SYN FLOOD' ? 'SYN_FLOOD' : d.ip;
  threats[key] = d;
  renderThreats();
});

socket.on('attack_cleared', () => {
  threats = {};
  renderThreats();
  exitAttackMode();
});

socket.on('unblocked', d => {
  // Remove both possible keys — SYN_FLOOD fixed key and HTTP per-IP key
  delete threats['SYN_FLOOD'];
  delete threats[d.ip];
  renderThreats();
  addLog('INFO', `✅ Unblocked: ${d.ip}`);
});

socket.on('log', d => addLog(d.level, d.msg));

/* ── ATTACK MODE ── */
function enterAttackMode(rate, unique) {
  underAttack = true;
  $('header').className    = 'header attack';
  $('status-badge').className = 'status-badge attack';
  setText('status-text', '⚠ UNDER ATTACK');
  show('alert-bar');
  setText('alert-text', 'SYN FLOOD DETECTED — FIREWALL ACTIVE');
}

function exitAttackMode() {
  underAttack = false;
  $('header').className    = 'header safe';
  $('status-badge').className = 'status-badge safe';
  setText('status-text', 'SYSTEM PROTECTED');
  hide('alert-bar');
  hide('overlay');
}

/* ── RENDER THREATS ── */
function renderThreats() {
  const list  = $('threats-list');
  const items = Object.values(threats);
  const badge = $('threat-badge');

  if(items.length === 0) {
    badge.classList.add('hidden');
    list.innerHTML = `
      <div class="no-threats">
        <div class="no-threats-icon">✅</div>
        <div class="no-threats-text">No active threats</div>
        <div class="no-threats-sub">System is protecting normally</div>
      </div>`;
    return;
  }

  badge.classList.remove('hidden');
  setText('threat-badge', items.length);

  list.innerHTML = items.map(t => {
    const isSyn  = t.type.includes('SYN');
    const cls    = isSyn ? 'syn' : 'http';
    const color  = isSyn ? '#ff4757' : '#ffa502';
    const pct    = Math.min((t.rate / (synThreshold*2))*100, 100);
    const status = t.blocked
      ? '<span class="threat-status-block">🔒 FIREWALL BLOCKED</span>'
      : '<span class="threat-status-live">⚡ DETECTING</span>';
    const extra  = t.unique_ips
      ? `<div class="threat-stat"><div class="threat-stat-val">${t.unique_ips}</div><div class="threat-stat-lbl">SPOOFED IPs</div></div>`
      : `<div class="threat-stat"><div class="threat-stat-val">${(t.rf*100).toFixed(0)}%</div><div class="threat-stat-lbl">RF SCORE</div></div>`;

    return `<div class="threat-item ${cls}${t.blocked?' blocked':''}">
      <div class="threat-header">
        <span class="threat-type ${cls}">${t.type}</span>
        <span class="threat-ip">${t.ip}</span>
        ${status}
      </div>
      <div class="threat-stats">
        <div class="threat-stat">
          <div class="threat-stat-val red">${t.rate}/s</div>
          <div class="threat-stat-lbl">RATE</div>
        </div>
        <div class="threat-stat">
          <div class="threat-stat-val">${t.sustained || 0}s</div>
          <div class="threat-stat-lbl">DURATION</div>
        </div>
        ${extra}
      </div>
      <div class="threat-bar-wrap">
        <div class="threat-bar-fill" style="width:${pct}%;background:${color}"></div>
      </div>
      <div class="threat-actions">
        <button class="btn-unblock" onclick="unblock('${t.ip}')">Unblock IP</button>
      </div>
    </div>`;
  }).join('');
}

/* ── MODEL STATUS ── */
function renderModelStatus(ms) {
  const box = $('model-status-items');
  if(!box) return;
  const items = [
    { name: 'RF Model',     val: ms.rf  || 'NOT CHECKED' },
    { name: 'AE Model',     val: ms.ae  || 'NOT CHECKED' },
  ];
  box.innerHTML = items.map(m => {
    const ok  = m.val.startsWith('LOADED');
    const err = m.val.includes('FAILED') || m.val.includes('NOT FOUND') || m.val.includes('NOT INSTALLED');
    const cls = ok ? 'ok' : err ? 'err' : 'warn';
    return `<div class="model-item">
      <span class="model-name">${m.name}</span>
      <span class="model-val ${cls}">${m.val}</span>
    </div>`;
  }).join('');
}

/* ── LOG ── */
function addLog(level, msg) {
  const list = $('log-list');
  const el   = document.createElement('div');
  el.className = `log-entry ${level}`;
  el.innerHTML = `
    <span class="log-ts">${new Date().toLocaleTimeString('en-GB',{hour12:false})}</span>
    <span class="log-level">${level}</span>
    <span class="log-msg">${msg}</span>`;
  list.prepend(el);
  while(list.children.length > 200) list.removeChild(list.lastChild);
}

function clearLog() { $('log-list').innerHTML = ''; }

/* ── ACTIONS ── */
function unblock(ip) {
  fetch('/unblock', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ip})
  }).then(r=>r.json()).then(d=>{
    if(d.ok) addLog('INFO',`Unblocked: ${ip}`);
  });
}

function applySettings() {
  const syn   = parseInt($('sl-syn').value);
  const http  = parseInt($('sl-http').value);
  const block = parseInt($('sl-block').value);
  synThreshold = syn;
  fetch('/update_thresholds',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({syn, http, block})
  }).then(r=>r.json()).then(()=>{
    addLog('INFO', `Settings applied: SYN=${syn}/s HTTP=${http}/s Block@${block}s`);
  });
}

function resetSystem() {
  if(!confirm('Remove all firewall blocks and reset detection state?')) return;
  fetch('/reset',{method:'POST'}).then(r=>r.json()).then(()=>{
    threats = {};   // wipe all — SYN_FLOOD key and any HTTP keys
    renderThreats();
    exitAttackMode();
    setText('kpi-blocked-val','0');
    setText('kpi-peak-val','0');
    setText('kpi-syn-val','0');
    setText('kpi-unique-val','0');
    addLog('INFO','System reset — all blocks cleared');
  });
}

/* ── KPI HELPER ── */
function setKpiState(id, state) {
  const el = $(id);
  if(!el) return;
  el.className = 'kpi-card' + (state ? ' '+state : '');
}

/* ── UPTIME ── */
function fmtUptime(s) {
  const h = Math.floor(s/3600);
  const m = Math.floor((s%3600)/60);
  const sec = s%60;
  return `${pad(h)}:${pad(m)}:${pad(sec)}`;
}
function pad(n){ return String(n).padStart(2,'0'); }

/* ── CLOCK ── */
setInterval(()=>{
  setText('uptime-val', fmtUptime(
    Math.floor((Date.now()/1000) - window._startTs)
  ));
}, 1000);

/* ── SLIDERS ── */
$('sl-syn').addEventListener('input',  function(){ setText('v-syn',  this.value); });
$('sl-http').addEventListener('input', function(){ setText('v-http', this.value); });
$('sl-block').addEventListener('input',function(){ setText('v-block',this.value); });

/* ── INITIAL LOAD ── */
window._startTs = Date.now()/1000;

fetch('/get_stats').then(r=>r.json()).then(d=>{
  synThreshold   = d.syn_threshold  || 100;
  window._startTs = Date.now()/1000 - (d.uptime||0);

  $('sl-syn').value  = synThreshold;
  setText('v-syn',    synThreshold);

  addLog('INFO', d.models ? '✅ AI models loaded' : '⚠ Models unavailable — rate-based detection active');
  addLog('INFO', `Defender ready | SYN threshold: ${synThreshold}/s`);

  if(d.model_status) renderModelStatus(d.model_status);

  if(d.threats && d.threats.length>0) {
    d.threats.forEach(t => { threats[t.ip+'_'+t.type] = t; });
    renderThreats();
  }

  if(d.attack) enterAttackMode(d.syn_rate, d.unique_ips);
});