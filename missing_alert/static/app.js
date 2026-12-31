"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const esc = s => String(s).replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
  const paths = {
    run:"M6 4l13 8-13 8z", export:"M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
    import:"M12 16V4M7 9l5-5 5 5M4 15v5h16v-5",
    pass:"M12 3l8 3v6q-1 6-8 9-7-3-8-9V6zM8 12l3 3 5-6",
    miss:"M5 16h14l-2-4V9a5 5 0 0 0-10 0v3l-2 4m5 3q2 3 4 0M3 3l18 18",
    storage:"M4 5h16v5H4zM4 14h16v5H4zM7 7h1m-1 9h1",
    clock:"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l4 2",
    warn:"M12 3 2 20h20zM12 9v4m0 3v.2", back:"M4 4v6h6M4 10a8 8 0 1 1 1 7",
    arrow:"M4 12h16m-7-7 7 7-7 7"
  };
  const icon = name => `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.8" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
  const outcomes = {
    pass:["Pass","good"],miss:["Missed alert","bad"],unexpected:["Unexpected","bad"],
    incomplete:["Incomplete","warn"],siem:["SIEM mismatch","bad"]
  };
  const pill = (value,tone) => `<span class="pill ${tone}">${esc(value)}</span>`;
  const badge = c => pill(...outcomes[c.verdict]);
  const alertText = b => b == null ? "—" : b ? "Alert" : "Quiet";
  const service = {windows_security:"Windows Security",entra_signin:"Entra sign-in",entra_audit:"Entra audit"};
  const source = r => esc(service[r.source] || r.source);
  const fmt = x => x == null ? "—" : Number(x.toFixed(2)).toString();
  const time = r => r.created.slice(0,19).replace("T"," ") + " UTC";
  const demo = window.TMA_DEMO;
  const tabs = {overview:"Detection overview",telemetry:"Telemetry health",coverage:"ATT&CK coverage",history:"Replay history"};
  let config, report, history = [], active, filter = "all", pending = false;
  const tab = () => Object.hasOwn(tabs, location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  const showError = msg => { $("error").textContent = msg; $("error").hidden = !msg; };
  const api = async (path, data) => {
    const response = await fetch("/api/" + path, data === undefined ? {} : {
      method:"POST", headers:{"Content-Type":"application/json","X-TMA":"1"}, body:data
    });
    const result = await response.json();
    if (!response.ok) throw Error(result.detail || "Request failed");
    return result;
  };
  function modal(title, html) {
    $("dialog-title").textContent = title;
    $("dialog-body").innerHTML = html;
    if (!$("modal").open) $("modal").showModal();
    $("modal").scrollTop = 0;
  }
  function focusReport(r, change = true) {
    report = r;
    active = (r.results.find(x=>x.verdict!=="pass") || r.results[0]).id;
    filter = "all";
    if (Object.hasOwn(config.profiles,r.profile)) $("profile").value = r.profile;
    if (change && tab() !== "overview") location.hash = "overview";
    render();
  }
  async function start(payload, change = true) {
    if (pending) return;
    pending = true;
    $("run").disabled = true;
    showError("");
    try {
      const r = demo ? demo.runs[payload.profile] :
        await api("runs",typeof payload === "string" ? payload : JSON.stringify(payload));
      if (demo) {
        history = [r,...history.filter(h=>h.id!==r.id)];
      } else {
        history = await api("runs");
      }
      $("modal").close();
      focusReport(r, change);
    } catch (e) {
      if ($("modal").open && $("import-error")) $("import-error").textContent = e.message;
      else showError(e.message);
    } finally { pending = false; $("run").disabled = false; }
  }
  function metrics() {
    const s = report.summary;
    const card = (label,value,description,tone,kind) => `<section class="panel stat">
      <div class="label">${label}</div><div class="metric"><div>${value}</div>
      <span class="icon ${tone}">${icon(kind)}</span></div><small>${description}</small></section>`;
    const delays = report.results.flatMap(c=>c.trace.map(t=>t.delay));
    const slow = delays.filter(d=>d>report.sla).length;
    return `<div class="grid stats">
      ${card("Check pass rate",Math.round(s.passed/s.total*100)+"<small>%</small>",`${s.passed} of ${s.total} checks passed`,report.ok?"good":"warn","pass")}
      ${card("Missed alerts",`<span class="${s.missed?"bad":""}">${s.missed}</span>`,`${s.expected - s.missed} of ${s.expected} expected fired`,s.missed?"bad":"good","miss")}
      ${card("Unique events",`${s.unique}<small> / ${s.expected_events}</small>`,`${s.duplicates} duplicate${s.duplicates===1?"":"s"} ignored`,"info","storage")}
      ${card("Peak latency",delays.length?fmt(Math.max(...delays))+"<small> s</small>":"—",`${slow} over ${report.sla}s budget`,slow?"warn":"good","clock")}
      </div>`;
  }
  const reasons = {
    alias:"Source IP field renamed", missing:"Expected records missing", late:"Arrival outside budget",
    field:"Field contract failed", extra:"Unexpected records", source:"Source mismatch",
    conflict:"Conflicting event IDs",siem:"SIEM result differs", mismatch:"Rule outcome differs"
  };
  function traceView(c) {
    const r = report.rules[c.rule];
    const failed = c.verdict !== "pass";
    const key = Object.keys(c.issues)[0];
    const tip = failed ? c.tips.join(" ") :
      c.statuses.mapped ? "The replay accepted src_ip as source_ip. Review the alias in your collector before applying it to live data." :
      "The expected outcome matches this replay. Inspect the record trace to verify the grouping and event timing.";
    const next = {drift:"mapped",incident:"repaired",delay:"repaired",outage:"repaired",
                  baseline:"incident",mapped:"drift",repaired:"incident",duplicate:"baseline"}[report.profile];
    const nextLabel = {mapped:"Apply mapping & replay",repaired:"Replay recovery",incident:"Simulate incident",drift:"Replay field rename",baseline:"Run baseline"}[next];
    return `<div class="grid mid">
      <section class="panel padded">
        <div class="row"><h2>Replay trace</h2><div class="legend"><span><i class="key"></i>Rolling count</span><span><i class="key cut"></i>Threshold</span></div></div>
        <div class="sub"><span class="chip">${esc(c.id)}</span>${esc(r.title)} · ${r.seconds}s window</div>
        <div class="chart" id="chart"></div>
        <div class="row"><small>Peak <b>${c.peak}</b> / ${r.threshold} required · ${c.received} records</small>
        <button class="plain" data-inspect="${esc(c.id)}">Inspect events ${icon("arrow")}</button></div>
      </section>
      <section class="panel padded finding">
        <div class="row"><h2>Investigation</h2>${badge(c)}</div>
        <div class="tiphead ${failed?"bad":"good"}">${icon(failed?"warn":"pass")}<span>${esc(reasons[key] || "Expected outcome confirmed")}</span></div>
        <p>${esc(tip)}</p>
        <div class="ruleline"><small>Expected &nbsp; <code>${alertText(c.expected)}</code> &nbsp; · &nbsp; Replay &nbsp; <code>${alertText(c.observed)}</code></small></div>
        <div class="fix">${next?`<button data-replay="${next}">${icon("back")}${nextLabel}</button>`:""}
        ${config.ai?'<button data-ai>Local AI summary</button>':""}</div>
      </section></div>`;
  }
  function chart(c) {
    const el = $("chart");
    if (!el) return;
    const threshold = report.rules[c.rule].threshold;
    if (!c.trace.length) {el.innerHTML = '<div class="empty">No events received in this case.</div>';return;}
    const w = Math.max(225, Math.floor(el.clientWidth)), left = 36, right = w-16, bottom=152;
    const top = Math.max(c.peak,threshold), max = top*1.1;
    const x = i => c.trace.length===1?(right+left)/2:left+(right-left)*i/(c.trace.length-1);
    const y = n => bottom-140*n/max;
    const line = c.trace.map((t,i)=>[x(i),y(t.count??0),t.count,t.status,i]).filter(p=>p[2]!=null);
    const ticks = [...new Set([0,Math.floor(top/3),Math.floor(2*top/3),top,threshold])].filter(n=>n===threshold || Math.abs(y(n)-y(threshold))>12);
    const yAxis = ticks.map(n=>`<path class="${n===threshold?"cut":"guide"}" d="M${left} ${y(n)}H${right}"/><text x="${left-7}" y="${y(n)+4}" text-anchor="end">${n}</text>`).join("");
    const step = Math.max(1, Math.ceil(c.trace.length / Math.floor(w/47)));
    const xAxis = c.trace.map((t,i)=>i%step?"":`<text x="${x(i)}" y="174" text-anchor="middle">${i+1}</text>`).join("");
    const d = line.map(([a,b],i)=>`${i?"L":"M"}${a} ${b}`).join(" ");
    const marks = line.length>100?"":line.map(([a,b,v,s,i])=>`<circle class="pt" cx="${a}" cy="${b}" r="3.7"><title>Event ${i+1} · ${s} · count ${v}</title></circle>`).join("");
    const skipped = c.trace.map((t,i)=>t.count===null && !["filtered","duplicate"].includes(t.status) ?
      `<circle class="reject" cx="${x(i)}" cy="${bottom}" r="4"><title>Excluded · ${esc(t.status)}</title></circle>`:"").join("");
    const shape = line.length?`<path fill="url(#fade)" d="${d} V${bottom} H${line[0][0]} Z"/><path class="path" d="${d}"/>`:"";
    el.innerHTML = `<svg viewBox="0 0 ${w} 188" role="img" aria-label="Group count by event in time order. Peak ${c.peak}, threshold ${threshold}.">
      <defs><linearGradient id="fade" x2="0" y2="1"><stop stop-color="#56e5bd" stop-opacity=".23"/><stop offset="1" stop-color="#56e5bd" stop-opacity=".01"/></linearGradient></defs>
      ${yAxis}${xAxis}${shape}${marks}${skipped}</svg>
      <small>Event order · count for each event’s group${skipped?' · <span class="bad">● Excluded</span>':""}</small>`;
  }
  function casesTable() {
    const visible = report.results.filter(c=>filter==="all" || (filter==="pass")===(c.verdict==="pass"));
    const hasSiem = report.results[0].siem_alert!==null;
    return `<section class="panel"><div class="row panelhead"><h2>Detection checks <small>· ${visible.length}</small></h2>
      <div class="toolbox">${[["all","All"],["review","Needs review"],["pass","Passed"]].map(([key,label])=>
        `<button data-filter="${key}" aria-pressed="${filter===key}">${label}</button>`).join("")}</div></div>
      <div class="scroll"><table><thead><tr><th>Case</th><th>Detection</th><th>Source</th><th>Expected</th><th>Replay</th>
      ${hasSiem?"<th>SIEM</th>":""}<th>Result</th><th>Evidence</th></tr></thead><tbody>
      ${visible.map(c=>{
        const r=report.rules[c.rule];
        return `<tr data-case="${esc(c.id)}" class="${c.id===active?"active":""}">
          <td class="id">${esc(c.id)}</td><td><button class="plain" data-select="${esc(c.id)}">${esc(r.title)}</button></td>
          <td>${source(r)}</td><td>${alertText(c.expected)}</td><td>${alertText(c.observed)}</td>
          ${hasSiem?`<td class="${c.siem_alert!==c.expected?"bad":""}">${alertText(c.siem_alert)}</td>`:""}
          <td>${badge(c)}</td><td><button class="plain" data-inspect="${esc(c.id)}">Details ↗</button></td></tr>`;
      }).join("")}</tbody></table></div>${visible.length?"":'<div class="empty">No matching checks in this run.</div>'}</section>`;
  }

  function inspect(c) {
    const r = report.rules[c.rule];
    modal(c.id+" · "+r.title,`<div class="row">${badge(c)}<span class="mono">${esc(r.technique)} · ${source(r)}</span></div>
      <p>${esc(c.tips.join(" ") || "All checks passed for this case.")}</p>
      <div class="inline"><span>Expected <b>${alertText(c.expected)}</b></span><span>Replay <b>${alertText(c.observed)}</b></span>
      <span>SIEM <b>${alertText(c.siem_alert)}</b></span></div>
      <p>${r.threshold} or more ${r.distinct?`distinct ${esc(r.distinct)} values`:"matches"} per ${esc(r.groups.join(" + "))} in ${r.seconds}s. First alert at input row ${c.first??"—"}.</p>
      <pre>${esc(JSON.stringify(r.selection,null,2))}</pre>
      <div class="row"><h3>Event evidence</h3><small>${c.unique} of ${c.expected_events} unique records</small></div>
      <div class="scroll"><table><thead><tr><th>Row</th><th>Time (UTC)</th><th>Lag</th><th>Decision</th><th>Group count</th></tr></thead>
      <tbody>${c.trace.map(t=>`<tr><td>${t.row}</td><td class="mono">${esc(t.time.replace("T"," "))}</td><td>${fmt(t.delay)}s</td>
      <td class="${t.count!=null?"good":["filtered","duplicate"].includes(t.status)?"muted":"bad"}">${esc(t.status)} ${esc(t.field)}</td><td>${t.count??"—"}${t.row===c.first?" • fired":""}</td></tr>`).join("")}</tbody></table></div>
      <small>Rows follow event time. Raw values are omitted. A dash in the SIEM column means there was no external observation.</small>`);
  }
  function telemetry() {
    const rows = [...new Set(Object.values(report.rules).map(r=>r.source))].map(key=>{
      const cases = report.results.filter(c=>report.rules[c.rule].source===key);
      if (!cases.length) return `<tr><td>${source({source:key})}</td><td colspan="5">Untested</td></tr>`;
      const total = k=>cases.reduce((n,c)=>n+c[k],0);
      const lag = cases.flatMap(c=>c.trace.map(t=>t.delay)).sort((a,b)=>a-b);
      const flags = [...new Set(cases.flatMap(c=>Object.keys(c.issues)))].filter(k=>!["siem","mismatch"].includes(k));
      return `<tr><td>${source({source:key})}</td><td>${total("unique")} / ${total("expected_events")}</td>
        <td>${total("received")}</td><td>${fmt(lag[Math.ceil(.95*lag.length)-1])}</td>
        <td>${fmt(lag.at(-1))}</td><td>${flags.length?pill(flags.join(", "),"warn"):pill("Healthy","good")}</td></tr>`;
    });
    const findings = report.results.filter(c=>Object.keys(c.issues).length || c.statuses.duplicate || c.statuses.mapped);
    return metrics()+`<section class="panel lower"><div class="panelhead"><h2>Connector health</h2><div class="sub">Unique arrivals are compared with each case manifest. Latency is measured from event to receipt.</div></div>
      <div class="scroll"><table><thead><tr><th>Expected stream</th><th>Unique / planned</th><th>Received</th><th>P95 (s)</th><th>Max (s)</th><th>Health</th></tr></thead><tbody>${rows.join("")}</tbody></table></div></section>
      <div class="grid tiles">${findings.map(c=>`<section class="panel padded"><div class="row"><span class="chip">${esc(c.id)}</span>${badge(c)}</div>
      <h3>${esc(report.rules[c.rule].title)}</h3><p>${esc(c.tips.join(" ") || (c.statuses.mapped ? "Field mapping applied." : "Duplicate delivery ignored."))}</p>
      <button class="plain lower" data-inspect="${esc(c.id)}">View evidence ↗</button></section>`).join("")}</div>`;
  }
  function coverage() {
    return `<div class="copy">Each bar segment represents one case in this rule pack. A passing synthetic check establishes only the tested behavior.</div>
      <div class="grid tiles">${Object.values(report.rules).sort((a,b)=>a.tactic.localeCompare(b.tactic)).map(r=>{
        const cases = report.results.filter(c=>c.rule===r.key);
        const pass = cases.filter(c=>c.verdict==="pass").length;
        const pos = cases.filter(c=>c.expected).length;
        const sample = cases.find(c=>c.verdict!=="pass")||cases[0];
        return `<section class="panel padded"><div class="row"><div class="eyebrow">${esc(r.tactic)}</div><span class="chip">${esc(r.technique)}</span></div>
          <h3>${esc(r.title)}</h3><p>${source(r)} · ${cases.length?`${pos} positive, ${cases.length-pos} negative`:"Untested"}</p>
          <div class="tilemark">${cases.length?cases.map(c=>`<span class="${c.verdict==="pass"?"good":"bad"}"></span>`).join(""):'<span class="muted"></span>'}</div>
          <div class="row"><small>${pass} of ${cases.length} passed</small>${sample?`<button class="plain" data-inspect="${esc(sample.id)}">Inspect ↗</button>`:""}</div></section>`;
      }).join("")}</div>`;
  }
  function past() {
    return `<section class="panel"><div class="panelhead"><h2>${demo?"Saved scenarios opened this session":"Last 50 local runs"}</h2>
      <div class="sub">Open a run to investigate, or compare its case outcomes with the displayed run.</div></div>
      <div class="scroll"><table><thead><tr><th>Run</th><th>Profile</th><th>Created (UTC)</th><th>Checks</th><th>Gate</th><th>Actions</th></tr></thead><tbody>
      ${history.map(r=>`<tr><td class="id">${r.id.slice(0,8)}</td><td>${esc(r.name)}</td><td>${time(r).slice(0,19)}</td><td>${r.summary.passed} / ${r.summary.total}</td>
      <td>${r.ok?pill("Passed","good"):pill("Review","bad")}</td><td class="inline"><button data-open="${r.id}">Open</button>
      ${r.id!==report.id?`<button data-compare="${r.id}">Compare</button>`:""}</td></tr>`).join("")}</tbody></table></div></section>`;
  }
  function compare(a,b) {
    const rows = [...new Set([...a.results,...b.results].map(c=>c.id))].map(id=>{
      const before=a.results.find(c=>c.id===id),after=b.results.find(c=>c.id===id);
      const cell=c=>c?badge(c)+" · "+alertText(c.observed):"—";
      const changed = before?.rule!==after?.rule || before?.expected!==after?.expected;
      return `<tr><td>${esc(id)} ${changed?"(case changed)":""}</td><td>${cell(before)}</td><td>${cell(after)}</td></tr>`;
    });
    modal("Compare replays",`<p>${a.input_digest===b.input_digest?"Same input":"Different inputs"} · ${a.rules_digest===b.rules_digest?"Same rules":"Different rules"} · Matched by case ID</p>
      <div class="scroll"><table><thead><tr><th>Case</th><th>${esc(a.name)} · ${a.id.slice(0,6)}</th><th>${esc(b.name)} · ${b.id.slice(0,6)}</th></tr></thead>
      <tbody>${rows.join("")}</tbody></table></div>`);
  }
  function render() {
    if (!report) return;
    const page = tab();
    document.querySelectorAll("nav a").forEach(a=>{
      if (a.hash==="#"+page) a.setAttribute("aria-current","page");
      else a.removeAttribute("aria-current");
    });
    $("title").textContent = tabs[page];
    $("eyebrow").textContent = report.profile==="import"?"IMPORTED EVIDENCE":"SYNTHETIC LAB";
    $("status").innerHTML = (report.ok?pill("Checks passed","good"):pill("Review required","bad"))+
      `<b>${esc(report.name)}</b><span class="mono">#${report.id.slice(0,8)}</span><span>${time(report)}</span>`;
    const selected = report.results.find(c=>c.id===active);
    $("page").innerHTML = page==="history"?past():page==="coverage"?coverage():page==="telemetry"?telemetry():
      metrics()+traceView(selected)+casesTable();
    if (page==="overview") chart(selected);
    $("export").disabled = false;
  }
  function saveFile(data, mime, ext) {
    const link=document.createElement("a");
    link.download="replay-"+report.id.slice(0,12)+"."+ext;
    link.href=URL.createObjectURL(new Blob([data],{type:mime}));
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),15000);
  }
  $("page").addEventListener("click",async e=>{
    const node=e.target.closest("button, tr[data-case]");
    if (!node || pending) return;
    const d=node.dataset;
    try {
      if (d.filter) {
        filter=d.filter; render();
        document.querySelector(`[data-filter="${filter}"]`).focus({preventScroll:true});
      } else if (d.inspect) inspect(report.results.find(c=>c.id===d.inspect));
      else if (d.select||d.case) {
        active=d.select||d.case;render();
        document.querySelector(".mid").scrollIntoView({block:"start"});
        document.querySelector(".mid button").focus({preventScroll:true});
      } else if (d.replay) await start({profile:d.replay});
      else if (d.open||d.compare) {
        const id=d.open||d.compare;
        const r=demo?history.find(item=>item.id===id):await api("runs/"+id);
        if (d.open) focusReport(r);
        else compare(r,report);
      } else if ("ai" in d) {
        modal("Local AI summary",'<p id="advice">Waiting for the local model…</p><small>Advisory only. Verify against the event evidence.</small>');
        const target=$("advice");
        try {target.textContent=(await api("runs/"+report.id+"/explain","{}")).advice;}
        catch(err) {target.textContent=err.message;}
      }
    } catch(err) {showError(err.message);}
  });
  $("close").onclick=()=>$("modal").close();
  $("run").onclick=()=>start({profile:$("profile").value});
  $("export").onclick=()=>{
    if (!report) return;
    modal("Export run",`<p>Download the investigation summary or the full decision trace. Review case IDs and times before sharing.</p>
      <div class="inline"><button class="primary" id="markdown">Markdown report</button><button id="json">JSON evidence</button><button id="print">Print view</button></div>`);
    $("markdown").onclick=async()=>{
      if (demo) saveFile(demo.reports[report.profile],"text/markdown","md");
      else {
        try {
          const res=await fetch("/api/runs/"+report.id+"/report");
          if (!res.ok) throw Error("This report has expired. Export JSON evidence instead.");
          saveFile(await res.text(),"text/markdown","md");
        } catch(e) { $("modal").close(); showError(e.message); }
      }
    };
    $("json").onclick=()=>saveFile(JSON.stringify(report,null,2),"application/json","json");
    $("print").onclick=()=>{$("modal").close();window.print();};
  };
  $("import").onclick=()=>{
    modal("Replay a sanitized suite",`<p>Select a local suite JSON file up to 2 MB. Use the provided CSV converter for Windows exports. Only the run summary and decision trace are kept in local history.</p>
      <input type="file" accept=".json" id="file" aria-label="Suite file">
      <div class="bad" id="import-error" role="alert"></div>
      <div><button id="submit" class="primary">Validate &amp; replay</button></div>`);
    $("submit").onclick=async()=>{
      const f=$("file").files[0];
      if (!f || f.size>2000000) { $("import-error").textContent="Select a JSON suite up to 2 MB.";return; }
      try {
        const input=await f.text();
        if (!Array.isArray(JSON.parse(input)?.cases)) throw Error("A cases array is required.");
        await start(input);
      } catch(err) { $("import-error").textContent="Invalid file. Check the JSON format and cases array."; }
    };
  };
  window.addEventListener("hashchange",render);
  window.addEventListener("resize",()=>{if (report && tab()==="overview") chart(report.results.find(c=>c.id===active));});
  async function init() {
    $("export").disabled = true;
    config=demo?demo.config:await api("config");
    $("mode").textContent=demo?"Offline preview":"Local engine";
    $("version").textContent="v"+config.version;
    $("import").hidden=!!demo;
    for (const name of ["import","export","run"]) $(name).insertAdjacentHTML("afterbegin",icon(name));
    $("profile").innerHTML=Object.entries(config.profiles).map(([id,name])=>`<option value="${esc(id)}">${esc(name)}</option>`).join("");
    $("profile").value="incident";
    if (demo) $("run").lastChild.textContent=" Open replay";
    else history=await api("runs");
    if (!history.length) await start({profile:"incident"},false);
    else focusReport(await api("runs/"+history[0].id),false);
  }
  init().catch(e=>showError("Dashboard unavailable. "+e.message));
})();
