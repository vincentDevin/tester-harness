  // ---------- Engagements ----------
  function viewEngagements(){
    setCrumb("<b>Engagements</b>"); loading();
    api("/api/engagements?limit=100").then(function(d){
      var items=d.items||[];
      view().innerHTML=panel('Engagements','<span>'+(d.total||items.length)+' total</span>',
        '<table><thead><tr><th>ID</th><th>Name</th><th>Target</th><th>Status</th><th>Started</th></tr></thead><tbody>'+
        (items.length?items.map(function(e){ var st=esc(e.status||""); return '<tr class="clk" data-go="/engagements/'+esc(e.id)+'"><td class="t-id">#'+esc(e.id)+'</td><td>'+esc(e.name||"")+'</td><td class="t-dim">'+esc(e.target_name||e.target||"")+'</td><td><span class="chip '+st+'">'+st+'</span>'+heldChip(e)+'</td><td class="t-faint">'+esc(fmtDate(e.started_at||e.created_at))+'</td></tr>'; }).join(""):'<tr><td colspan="5" class="empty">No engagements yet. Start one with the <b>start_engagement</b> MCP tool.</td></tr>')+
        '</tbody></table>');
    }).catch(fail);
  }

  function viewEngagement(id){
    var m=current(), later=null;
    // A hold, release or stop of this engagement re-renders it, wherever it came from.
    m.on("*", function(ev){
      if(!/^engagement_/.test(ev.type||"") || String(ev.engagement_id)!==String(id)) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()) router(); }, 300);
    });
    // A screenshot kept for this engagement redraws its evidence.
    var evidenceLater=null;
    m.on("screenshot_captured", function(ev){
      if(String(ev.engagement_id)!==String(id)) return;
      clearTimeout(evidenceLater); evidenceLater=setTimeout(function(){ if(m.alive()) loadEngEvidence(id); }, 150);
    });
    // CVE data, a sweep or a triage redraws the CVE queue.
    var cveLater=null;
    m.on("*", function(ev){
      var t=ev.type||"";
      if(!(/^cve_/.test(t) || t==="discovery_sweep")) return;
      if(ev.engagement_id && String(ev.engagement_id)!==String(id)) return;
      clearTimeout(cveLater); cveLater=setTimeout(function(){ if(m.alive()) loadEngCVEs(id); }, 200);
    });
    // A priority decision or a triage move redraws the priority queue.
    var priorityLater=null;
    m.on("*", function(ev){
      if(!/^finding_(priority|status)_changed$/.test(ev.type||"") || String(ev.engagement_id)!==String(id)) return;
      clearTimeout(priorityLater); priorityLater=setTimeout(function(){ if(m.alive()) loadEngPriority(id); }, 150);
    });
    // A retest's progress redraws its panel, here and on its baseline.
    var retestLater=null;
    m.on("*", function(ev){
      if(!/^retest_/.test(ev.type||"")) return;
      var base=ev.payload&&ev.payload.baseline_engagement_id;
      if(String(ev.engagement_id)!==String(id) && String(base)!==String(id)) return;
      clearTimeout(retestLater); retestLater=setTimeout(function(){ if(m.alive()) loadEngRetests(id); }, 150);
    });
    // Captured material, created artifacts and approvals redraw the v0.9.5
    // surfaces: a new vantage artifact, a teardown or a secret destruction.
    var surfacesLater=null;
    m.on("*", function(ev){
      if(!/^(vantage_|artifact_|captured_secret_|approval_)/.test(ev.type||"")) return;
      if(ev.engagement_id && String(ev.engagement_id)!==String(id)) return;
      clearTimeout(surfacesLater);
      surfacesLater=setTimeout(function(){ if(m.alive()){ loadEngVantages(id); loadEngArtifacts(id); loadEngSecrets(id); } }, 200);
    });
    setCrumb('<a data-go="/engagements">Engagements</a> / <b>#'+esc(id)+'</b>'); loading();
    Promise.all([
      api("/api/engagements/"+id).catch(function(){return null;}),
      api("/api/engagements/"+id+"/findings").catch(function(){return {items:[]};}),
      api("/api/engagements/"+id+"/detection").catch(function(){return {items:[]};}),
      api("/api/engagements/"+id+"/research").catch(function(){return {assets:[],notes:[],asset_counts:{}};})
    ]).then(function(res){
      var e=res[0]; if(!e){ fail({message:"engagement not found"}); return; }
      var findings=res[1].items||[], det=res[2].items||[];
      var osint=res[3]||{}, assets=osint.assets||[], notes=osint.notes||[];
      var st=esc(e.status||"");
      view().innerHTML =
        panel(esc(e.name||("Engagement #"+id))+' <span class="chip '+st+'" style="margin-left:6px">'+st+'</span>',
          '<button class="btn" data-go="/coverage/'+esc(id)+'">Coverage</button> <button class="btn" data-go="/report/'+esc(id)+'">Report</button> <button class="btn" id="engExport" title="A tar of the engagement\'s record, signed by this instance">Export audit bundle</button>'+
          (finished(e)?' <button class="btn" id="engExportFull" title="The audit bundle with the report, findings and working record">Export full bundle…</button>':''),
          '<div class="kv"><div class="k">Target</div><div class="v">'+esc(e.target_name||e.target||"")+(e.target_version?' <span class="t-faint mono">'+esc(e.target_version)+'</span>':'')+'</div>'+
          '<div class="k">Role</div><div class="v mono">'+esc(e.role_id||"—")+'</div>'+
          '<div class="k">Started</div><div class="v">'+esc(fmtDate(e.started_at))+'</div>'+
          (e.finished_at?'<div class="k">Finished</div><div class="v">'+esc(fmtDate(e.finished_at))+'</div>':'')+
          '<div class="k">Findings</div><div class="v">'+findings.length+'</div>'+
          '<div class="k" id="engExportedK"'+(lastExport[id]?'':' hidden')+'>Exported</div><div class="v mono" id="engExported"'+(lastExport[id]?'':' hidden')+'>'+
            esc(lastExport[id]||"")+'</div></div>'+
          engControl(e))+
        '<div id="engExportOpts"></div>'+
        '<div id="engAuth"></div>'+
        '<div id="engRoE"></div>'+
        '<div id="engVantages"></div>'+
        '<div id="engArtifacts"></div>'+
        '<div id="engSecrets"></div>'+
        '<div id="engRetests"></div>'+
        '<div id="engOutcome"></div>'+
        '<div id="engMitigations"></div>'+
        '<div id="engPriority"></div>'+
        panel('Findings','<span>'+findings.length+'</span>',
          '<table><thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th>ATT&CK</th><th>Status</th></tr></thead><tbody>'+
          (findings.length?findings.map(function(f){ return '<tr class="clk" data-go="/findings/'+esc(f.id)+'"><td><span class="sev '+esc((f.severity||"").toLowerCase())+'">'+esc(f.severity||"")+'</span></td><td>'+esc(f.title||"")+'</td><td>'+evidenceGradeChip(f.evidence_grade)+'</td><td class="sev t-dim">'+esc(f.attck_technique_id||"—")+'</td><td class="t-dim">'+esc(f.status||"")+'</td></tr>'; }).join(""):'<tr><td colspan="5" class="empty">No findings recorded for this engagement.</td></tr>')+
          '</tbody></table>')+
        '<div id="engAgents"></div>'+
        '<div id="engTerminal"></div>'+
        '<div id="engHTTP"></div>'+
        '<div id="engEvidence"></div>'+
        '<div id="engCVEs"></div>'+
        panel('Detection results','<span>'+det.length+'</span>',
          '<table><thead><tr><th>Technique</th><th>Verdict</th><th>Source</th><th>When</th></tr></thead><tbody>'+
          (det.length?det.map(function(x){ return '<tr><td class="sev">'+esc(x.attck_technique_id||x.technique||"")+'</td><td><span class="chip '+esc(x.verdict||"")+'">'+esc(x.verdict||"")+'</span></td><td class="t-dim">'+esc(x.source||"")+'</td><td class="t-faint">'+esc(fmtDate(x.created_at))+'</td></tr>'; }).join(""):'<tr><td colspan="4" class="empty">No detection verdicts yet. Adjudicate attempts against your sensors to populate this.</td></tr>')+
          '</tbody></table>')+
        '<div id="engAssets"></div>'+
        panel('Research notes','<span>'+notes.length+'</span>',
          (notes.length?notes.map(function(n){ return '<div style="padding:12px 16px; border-bottom:1px solid var(--line-soft)"><div style="display:flex; gap:10px; align-items:baseline; flex-wrap:wrap"><span class="chip">'+esc(n.topic||"general")+'</span>'+(n.heading?'<b>'+esc(n.heading)+'</b>':'')+'<span style="margin-left:auto" class="t-faint">'+esc(n.source||"")+' · '+esc(fmtDate(n.created_at))+'</span></div><pre style="white-space:pre-wrap; font-size:12px; margin:8px 0 0; font-family:inherit">'+esc(n.body||"")+'</pre></div>'; }).join(""):'<div class="empty">No research notes yet. <b>osint_sweep</b> records WHOIS/DNS/summary notes here; add your own with <b>research_append</b>.</div>'));
      wireEngControl(id);
      loadEngAuth(id, e.status);
      loadEngRoE(id, e.status);
      loadEngAgents(id);
      loadEngTerminal(id, e.status);
      loadEngHTTP(id);
      loadEngRetests(id);
      loadEngVantages(id);
      loadEngArtifacts(id);
      loadEngSecrets(id);
      loadEngOutcome(id);
      loadEngMitigations(id);
      loadEngPriority(id);
      loadEngEvidence(id);
      loadEngCVEs(id);
      loadEngAssets(id, assets);
      $("engExport").onclick=function(){ exportBundle(id, this, "audit", [], false); };
      if($("engExportFull")) $("engExportFull").onclick=function(){ showFullExport(id); };
    }).catch(fail);
  }

  // ---------- Retests ----------
  // loadEngRetests lists the engagement's retests, or a retest engagement's
  // own run, each with what it showed about each finding as results arrive.
  // A retest runs once its Rules of Engagement are signed on its own
  // engagement; a run whose checks need secrets is started here with them.
  function loadEngRetests(id){
    api("/api/engagements/"+id+"/retests").then(function(r){
      var el=$("engRetests"); if(!el) return;
      var runs=r.retests||[];
      var own=runs.filter(function(x){ return String(x.retest_engagement_id)===String(id); })[0];
      var list=own?[own]:runs.filter(function(x){ return String(x.baseline_engagement_id)===String(id); });
      var meta='<span>'+list.length+'</span>'+(own?'':' <button class="btn" id="engRetestOpen" title="Re-run each finding\'s recorded check in an engagement of its own">Retest findings</button>');
      // A redraw keeps what the operator has typed into a pending run's
      // secrets: a retest event can arrive while they type.
      var typed={};
      el.querySelectorAll("[data-secret]").forEach(function(i){ typed[i.getAttribute("data-run")+" "+i.getAttribute("data-secret")]=i.value; });
      var intro=own?'<div class="t-dim" style="padding:12px 16px; border-bottom:1px solid var(--line-soft)">This engagement retests <a data-go="/engagements/'+esc(own.baseline_engagement_id)+'">engagement #'+esc(own.baseline_engagement_id)+'</a>. A finding reads fixed only when the target answered and its check no longer held.</div>':'';
      el.innerHTML=panel('Retests', meta, intro+(list.length?list.map(retestBlock).join(""):
        '<div class="empty">No retests yet. A retest re-runs each finding\'s recorded check in an engagement of its own, once an operator signs its Rules of Engagement.</div>'));
      var open=$("engRetestOpen"); if(open) open.onclick=function(){ openRetest(id, open); };
      el.querySelectorAll("[data-secret]").forEach(function(i){ i.value=typed[i.getAttribute("data-run")+" "+i.getAttribute("data-secret")]||""; });
      el.querySelectorAll("[data-retest-start]").forEach(function(b){ b.onclick=function(){ startRetest(b); }; });
      list.forEach(function(run){ if(run.status!=="pending") loadRetestResults(run.id); });
    }).catch(function(){});
  }
  var RETEST_STATUS={pending:"planned", running:"running", finished:"complete", interrupted:"failed"};
  function retestBlock(run){
    var st=run.status||"", needs=run.needs_secrets||[];
    var h='<div style="padding:12px 16px; border-bottom:1px solid var(--line-soft)"><div style="display:flex; gap:10px; align-items:baseline; flex-wrap:wrap">'+
      '<b>Run #'+esc(run.id)+'</b><span class="chip '+esc(RETEST_STATUS[st]||"")+'">'+esc(st)+'</span>'+
      '<span class="t-dim">'+(run.finding_ids||[]).length+' finding(s)</span>'+
      '<a data-go="/engagements/'+esc(run.retest_engagement_id)+'">retest engagement #'+esc(run.retest_engagement_id)+'</a>'+
      '<span style="margin-left:auto" class="t-faint">'+esc(run.requested_by||"")+' · '+esc(fmtDate(run.created_at))+'</span></div>';
    if(st==="pending"){
      h+='<div class="t-dim" style="margin-top:8px">'+(needs.length?
        'Its checks need secrets. Sign its Rules of Engagement on the retest engagement, then start it here; the secrets are held for the run only, never stored.':
        'It starts by itself once its Rules of Engagement are signed on the retest engagement.')+'</div>'+
        '<div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-top:8px">'+
        needs.map(function(n){ return '<label class="t-dim mono">'+esc(n)+' <input type="password" autocomplete="off" data-secret="'+esc(n)+'" data-run="'+esc(run.id)+'"></label>'; }).join("")+
        '<button class="btn" data-retest-start="'+esc(run.id)+'">Start</button></div>';
    }
    return h+'</div><div id="retestResults'+esc(run.id)+'"></div>';
  }
  var RETEST_OUTCOME={fixed:["ok","fixed, verified"], still_vulnerable:["failed","still vulnerable"], regressed:["broken","regressed"],
    inconclusive:["partial","inconclusive"], refused:["partial","refused"], not_retestable:["","retest manually"]};
  function loadRetestResults(runID){
    api("/api/retests/"+runID).then(function(r){
      var el=$("retestResults"+runID); if(!el) return;
      var res=r.results||[];
      el.innerHTML='<table><thead><tr><th>Finding</th><th>Outcome</th><th>Target answered</th><th>Why</th><th>Ran</th></tr></thead><tbody>'+
        (res.length?res.map(function(x){
          var o=RETEST_OUTCOME[x.outcome]||["",x.outcome];
          return '<tr><td><a data-go="/findings/'+esc(x.finding_id)+'">#'+esc(x.finding_id)+'</a></td><td><span class="chip '+esc(o[0])+'">'+esc(o[1])+'</span></td>'+
            '<td class="t-dim">'+(x.answered?"yes":"no")+'</td><td class="t-dim">'+esc(x.detail||"")+'</td><td class="mono t-faint">'+esc((x.execution_ids||[]).join(", ")||"—")+'</td></tr>';
        }).join(""):'<tr><td colspan="5" class="empty">No finding re-checked yet.</td></tr>')+
        '</tbody></table>';
    }).catch(function(){});
  }
  function openRetest(id, btn){
    btn.disabled=true;
    send("POST", "/api/engagements/"+encodeURIComponent(id)+"/retests", {}).then(function(r){
      var run=r.retest||{};
      toast("Retest set up", "Engagement #"+run.retest_engagement_id+": "+(r.next||""), "info");
      loadEngRetests(id);
    }, function(err){ btn.disabled=false; toast("No retest set up", err.message||String(err), "crit"); });
  }
  function startRetest(btn){
    var run=btn.getAttribute("data-retest-start"), secrets={};
    document.querySelectorAll('[data-secret][data-run="'+run+'"]').forEach(function(i){ secrets[i.getAttribute("data-secret")]=i.value; });
    btn.disabled=true;
    send("POST", "/api/retests/"+encodeURIComponent(run)+"/start", {secrets:secrets}).then(function(){
      document.querySelectorAll('[data-secret][data-run="'+run+'"]').forEach(function(i){ i.value=""; });
      toast("Retest started", "Run #"+run+": results arrive per finding.", "info");
    }, function(err){ btn.disabled=false; toast("Not started", err.message||String(err), "crit"); });
  }

  // loadEngHTTP lists the engagement's captured HTTP; an exchange opens to its
  // request and response, read from its evidence document. The list can be
  // narrowed to the protocol the client spoke: gRPC is HTTP/2.
  var httpProtocol={};
  function loadEngHTTP(id){
    var proto=httpProtocol[id]||"";
    api("/api/engagements/"+id+"/http-exchanges"+(proto?"?protocol="+encodeURIComponent(proto):"")).then(function(r){
      var items=r.items||[], el=$("engHTTP"); if(!el) return;
      function opt(val, label){ return '<option value="'+esc(val)+'"'+(val===proto?' selected':'')+'>'+esc(label)+'</option>'; }
      var meta='<span>'+items.length+'</span> <select class="f" id="httpProto">'+opt("","every protocol")+opt("HTTP/1.1","HTTP/1.1")+opt("HTTP/2.0","HTTP/2 (gRPC)")+'</select>';
      el.innerHTML=panel('Captured HTTP', meta,
        '<table><thead><tr><th>When</th><th>Request</th><th>Status</th><th>Tool run</th><th></th></tr></thead><tbody>'+
        (items.length?groupByConnection(items).map(exchangeGroup).join(""):'<tr><td colspan="5" class="empty">'+(proto?'Nothing captured over '+esc(proto)+'.':
          'Nothing captured. HTTP is recorded only while the signed Rules of Engagement turn on <b>evidence.http_capture</b> and the egress gateway is on.')+'</td></tr>')+
        '</tbody></table>'+exchangeDoc("engHTTPDoc"));
      $("httpProto").onchange=function(){ httpProtocol[id]=this.value; loadEngHTTP(id); };
      wireExchanges(el, "engHTTPDoc");
    }).catch(function(){});
  }
  // GRPC_CODES names the gRPC status codes, by number.
  var GRPC_CODES=["OK","CANCELLED","UNKNOWN","INVALID_ARGUMENT","DEADLINE_EXCEEDED","NOT_FOUND","ALREADY_EXISTS","PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED","FAILED_PRECONDITION","ABORTED","OUT_OF_RANGE","UNIMPLEMENTED","INTERNAL","UNAVAILABLE","DATA_LOSS","UNAUTHENTICATED"];
  function grpcStatus(code, name){ return "grpc "+code+((name||GRPC_CODES[code])?" "+(name||GRPC_CODES[code]):""); }
  // groupByConnection keeps the list in time order but pulls the exchanges of
  // one HTTP/2 connection together, under the first of them and in the order
  // they started, so a connection's streams read as one. A connection with a
  // single exchange, and an exchange with no connection, stay a plain row.
  function groupByConnection(items){
    var conns={}, order=[];
    items.forEach(function(x){
      if(!x.conn_id){ order.push({one:x}); return; }
      if(!conns[x.conn_id]){ conns[x.conn_id]=[]; order.push({conn:x.conn_id}); }
      conns[x.conn_id].push(x);
    });
    return order.map(function(g){
      if(g.one) return g;
      var list=conns[g.conn];
      return list.length>1?{conn:g.conn, list:list}:{one:list[0]};
    });
  }
  function exchangeGroup(g){
    if(g.one) return exchangeRow(g.one, false);
    var short=g.conn.length>14?g.conn.slice(0,12)+"…":g.conn;
    return '<tr class="conn-head" data-conn="'+esc(g.conn)+'"><td colspan="5" class="t-faint"><span class="chip">HTTP/2</span> '+
      'Connection <span class="mono" title="'+esc(g.conn)+'">'+esc(short)+'</span> · '+g.list.length+' streams · '+esc(g.list[0].host)+'</td></tr>'+
      g.list.map(function(x){ return exchangeRow(x, true); }).join("");
  }
  function exchangeRow(x, inConn){
    var req=x.tunnelled?esc(x.host)+' <span class="t-faint">tunnelled, not intercepted</span>':(x.method?esc(x.method)+' '+esc(x.host)+esc(x.path||""):esc(x.host));
    if(x.protocol==="HTTP/2.0") req+=' <span class="chip">HTTP/2</span>';
    var status=esc(x.status||"—")+(x.grpc_status!=null?' <span class="chip'+(x.grpc_status===0?'':' finding')+'">'+esc(grpcStatus(x.grpc_status))+'</span>':'');
    return '<tr data-exchange-row="'+esc(x.id)+'"'+(inConn?' class="conn-member"':'')+'><td class="t-faint">'+esc(fmtDate(x.started_at))+'</td><td class="mono">'+req+(x.error?'<div class="t-faint">'+esc(x.error)+'</div>':'')+'</td>'+
      '<td>'+status+'</td><td class="t-dim mono">'+esc(x.execution_id||"—")+(x.execution_match==="overlap"?' <span class="t-faint">(calls overlapped)</span>':'')+'</td>'+
      '<td><button class="btn" data-exchange="'+esc(x.evidence_sha256)+'">View</button></td></tr>';
  }
  function exchangeDoc(id){ return '<pre id="'+id+'" class="mono" style="display:none; white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px; border-top:1px solid var(--line-soft)"></pre>'; }
  function wireExchanges(root, docID){
    root.querySelectorAll("[data-exchange]").forEach(function(b){ b.onclick=function(){ showExchange(b.getAttribute("data-exchange"), $(docID)); }; });
  }
  // showExchange reads an exchange's evidence document into el as text: what
  // a target sent never becomes markup.
  function showExchange(sha, el){
    if(!el) return;
    el.style.display="block"; el.textContent="Loading the exchange…";
    fetch("/api/evidence/"+encodeURIComponent(sha),{headers:headers()}).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      if(!r.ok) throw new Error("http "+r.status);
      return r.json();
    }).then(function(d){ el.textContent=exchangeText(d); }).catch(function(e){ el.textContent="Could not read the exchange: "+e.message; });
  }
  function exchangeText(d){
    var out=[((d.method||"")+" "+(d.url||d.host||"")).trim()+(d.status?" → "+d.status:"")+(d.duration_ms!=null?" ("+d.duration_ms+" ms)":"")+
      (d.protocol?" · "+d.protocol:"")];
    if(d.tls) out.push("TLS "+(d.tls.version||"")+" · "+(d.tls.subject||"no certificate")+" · "+(d.tls.verified?"verified":"not verified"));
    if(d.conn_id) out.push("Connection "+d.conn_id);
    if(d.tunnelled) out.push("Tunnelled, not intercepted: "+(d.bytes||0)+" bytes");
    if(d.error) out.push("Error: "+d.error);
    function headerLines(h){ Object.keys(h||{}).sort().forEach(function(k){ (h[k]||[]).forEach(function(v){ out.push(k+": "+v); }); }); }
    function part(name, m){
      if(!m) return;
      out.push("", "— "+name+" —");
      headerLines(m.headers);
      if(m.body_sha256) out.push("", "(a binary body of "+m.body_bytes+" bytes, kept as evidence "+m.body_sha256+")");
      else if(m.body) out.push("", m.body);
      if(m.truncated) out.push("(the body was cut at the capture limit)");
      if(m.trailers && Object.keys(m.trailers).length){ out.push("", "trailers:"); headerLines(m.trailers); }
    }
    part("request", d.request); part("response", d.response);
    if(d.grpc) grpcText(d.grpc, out);
    return out.join("\n");
  }
  // grpcText adds a gRPC call's reading: its method, the status it ended
  // with, and each side's messages field by field, as protoc --decode_raw
  // would print them.
  function grpcText(g, out){
    out.push("", "— gRPC"+(g.web?"-Web":"")+" —");
    var head=(g.service||"")+(g.method?"/"+g.method:"");
    if(g.status!=null) head+=" → "+g.status+(g.status_name?" "+g.status_name:"")+(g.message?": "+g.message:"");
    out.push(head||"(no method named)");
    function frames(side, list){
      (list||[]).forEach(function(f, i){
        var line=side+" message "+(i+1)+" ("+f.bytes+" bytes"+(f.compressed?", compressed":"")+")";
        if(f.trailers) out.push(line+", trailers: "+Object.keys(f.trailers).sort().map(function(k){ return k+": "+(f.trailers[k]||[]).join(", "); }).join("; "));
        else if(f.undecoded) out.push(line+": not read: "+f.undecoded);
        else out.push(line+": "+fieldsText(f.fields));
      });
    }
    frames("request", g.request); frames("response", g.response);
    (g.notes||[]).forEach(function(n){ out.push("note: "+n); });
  }
  function fieldsText(fields){
    if(!fields||!fields.length) return "(empty)";
    return fields.map(function(f){
      if(f.message) return f.n+" { "+fieldsText(f.message)+" }";
      if(f.text!=null) return f.n+": "+JSON.stringify(f.text);
      if(f.bytes!=null) return f.n+": <base64 "+f.bytes+">";
      return f.n+": "+f.uint;
    }).join(" ");
  }

  function finished(e){ return e.status==="complete"||e.status==="aborted"; }

  // lastExport is each engagement's last export this session, as shown on its
  // page: the export redraws the page, which keeps showing it.
  var lastExport={};

  // exportBundle saves the engagement's bundle: depth audit, or full with
  // the parts in include (evidence, authorization). While some of its rows
  // are not sealed the harness refuses; the operator may export anyway, and
  // the manifest then counts them as unsealed. The manifest's digest is shown
  // on the engagement's page.
  function exportBundle(id, btn, depth, include, allowUnsealed){
    btn.disabled=true;
    var q="depth="+depth+(include.length?"&include="+include.join(","):"")+(allowUnsealed?"&allow_unsealed=1":"");
    download("/api/engagements/"+encodeURIComponent(id)+"/export?"+q, "engagement-"+id+"-"+depth+".tar", "POST").then(function(h){
      var sum=h.get("X-Manifest-SHA256")||"";
      btn.disabled=false;
      toast((depth==="full"?"Full":"Audit")+" bundle exported", sum?"manifest "+sum.slice(0,12)+"…":"", "info");
      lastExport[id]=depth+" bundle, manifest sha256 "+sum;
      if($("engExported")){ $("engExported").textContent=lastExport[id]; $("engExported").hidden=$("engExportedK").hidden=false; }
    }, function(err){
      btn.disabled=false;
      if(err.status===409 && !allowUnsealed && /not yet sealed/.test(err.message||"") &&
        window.confirm(err.message+"\n\nExport now, recording them as unsealed?")) return exportBundle(id, btn, depth, include, true);
      toast("Not exported", err.message||String(err), "crit");
    });
  }

  // showFullExport offers a finished engagement's full bundle: the audit
  // bundle with its report, findings and working record, and, as the
  // operator chooses, its evidence blobs and the authorization's document.
  function showFullExport(id){
    var el=$("engExportOpts");
    if(el.innerHTML){ el.innerHTML=""; return; }
    el.innerHTML=panel('Export full bundle','<span class="t-dim">the audit bundle, the report, findings and working record</span>',
      '<div class="form">'+
        '<label class="hint"><input type="checkbox" id="exEvidence" checked/> the evidence blobs the record cites</label>'+
        '<label class="hint"><input type="checkbox" id="exAuth"/> the authorization\'s document</label>'+
        '<button class="btn go" id="exGo">Download full bundle</button></div>');
    $("exGo").onclick=function(){
      var include=[];
      if($("exEvidence").checked) include.push("evidence");
      if($("exAuth").checked) include.push("authorization");
      exportBundle(id, this, "full", include, false);
    };
  }

  // Activity by agent: one row per client key that acted in the engagement.
  // The shared admin token and local stdio cannot be told apart, so they share
  // one unattributed row.
  function loadEngAgents(id){
    if(!$("engAgents")) return;
    api("/api/engagements/"+id+"/agents").then(function(d){
      var rows=(d&&d.agents)||[];
      $("engAgents").innerHTML=panel('Activity by agent','<span>'+rows.length+'</span>',
        '<table><thead><tr><th>Client key</th><th>Model / prompt</th><th>Sessions</th><th>Tool calls</th><th>Refusals</th><th>Findings</th><th>Attempts</th><th>Last seen</th></tr></thead><tbody>'+
        (rows.length?rows.map(agentRow).join(""):'<tr><td colspan="8" class="empty">No agent action was recorded in this engagement.</td></tr>')+
        '</tbody></table>');
    }).catch(function(e){
      var msg=String(e&&e.message||e)==="http 503"?"Activity by agent is unavailable here (it needs Postgres).":"Could not load: "+(e&&e.message||e);
      $("engAgents").innerHTML=panel('Activity by agent','','<div class="empty">'+esc(msg)+'</div>');
    });
  }
  function agentRow(a){
    var who=a.api_key_id?esc(a.api_key_name||"unnamed key")+' <span class="t-faint mono">'+esc(a.api_key_id.slice(0,8))+'</span>':'<span class="t-dim">shared admin token or local stdio</span>';
    var declared=[a.agent_model,a.prompt_version].filter(Boolean).join(" / ");
    return '<tr><td>'+who+'</td><td class="t-dim">'+esc(declared||"—")+'</td><td class="mono">'+num(a.sessions)+'</td><td class="mono">'+num(a.tool_calls)+'</td>'+
      '<td>'+(a.refusals?'<span class="chip deny">'+esc(a.refusals)+'</span>':'<span class="mono">0</span>')+'</td><td class="mono">'+num(a.findings)+'</td><td class="mono">'+num(a.attempts)+'</td>'+
      '<td class="t-faint">'+esc(a.last_seen?fmtDate(a.last_seen):"—")+'</td></tr>';
  }

  // Rules of Engagement: the version in force, the open draft (editable while
  // the engagement is planned or running) and every version. Signing covers the
  // saved draft and takes effect at once.
  var ROE_TEMPLATE={ scope:{ hostnames:[], cidrs:[] }, tools:[], opsec:"" };
  function roeDoc(d){ if(!d) return {}; if(typeof d==="string"){ try { return JSON.parse(d); } catch(e){ return {}; } } return d; }
  function roeJSON(d){ return JSON.stringify(roeDoc(d), null, 2); }
  function loadEngRoE(id, status){
    if(!$("engRoE")) return;
    var open=status==="in_progress"||status==="planned";
    Promise.all([
      api("/api/engagements/"+id+"/roe").catch(function(){ return null; }),
      api("/api/engagements/"+id+"/authorization").catch(function(){ return null; })
    ]).then(function(res){
      var r=res[0], auth=res[1];
      if(!r){ $("engRoE").innerHTML=panel('Rules of Engagement','','<div class="empty">Rules of Engagement are unavailable here (they need Postgres).</div>'); return; }
      var cur=r.current, draft=r.draft, versions=r.versions||[];
      var chip=cur?'<span class="chip enabled">v'+esc(cur.version)+' in force</span>'
        :(status==="planned"?'<span class="chip planned">planned · not signed</span>':'<span class="chip">none signed</span>');
      var body='';
      if(cur){
        var cd=roeDoc(cur.document), tools=cd.tools||[];
        body+='<div class="kv">'+
          '<div class="k">In force</div><div class="v">v'+esc(cur.version)+' · signed by '+esc(cur.signed_by)+' · '+esc(fmtDate(cur.signed_at))+'</div>'+
          '<div class="k">Assurance</div><div class="v">'+assuranceHTML(cur)+'</div>'+
          '<div class="k">Content hash</div><div class="v mono">'+esc(cur.content_hash)+'</div>'+
          (cur.attestation?'<div class="k">Attestation</div><div class="v">'+esc(cur.attestation)+'</div>':'')+
          (cd.opsec?'<div class="k">Opsec</div><div class="v mono">'+esc(cd.opsec)+'</div>':'')+
          '<div class="k">Scope</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(cd.scope||{}, null, 2))+'</pre></div>'+
          '<div class="k">Tool rules</div><div class="v">'+(tools.length?tools.map(function(t){
            return '<div><span class="chip '+esc(t.action)+'">'+esc(t.action)+'</span> <span class="t-dim">'+esc(t.match_type)+'</span> <span class="mono">'+esc(t.pattern)+'</span>'+(t.reason?' <span class="t-faint">'+esc(t.reason)+'</span>':'')+'</div>';
          }).join(""):'<span class="t-faint">none</span>')+'</div>'+
          (cur.narrative?'<div class="k">Narrative</div><div class="v" style="white-space:pre-wrap">'+esc(cur.narrative)+'</div>':'')+
        '</div>';
      }
      if(open){
        var next=draft?draft.version:(versions.length?versions[0].version+1:1);
        body+='<div class="form" style="flex-direction:column; align-items:stretch">'+
          '<div class="hint"><b>'+(draft?'Draft v'+esc(draft.version):'New draft v'+esc(next))+'</b>'+
            (draft?' · drafted by '+esc(draft.drafted_by||"—")+' · '+esc(fmtDate(draft.updated_at)):(cur?' · starts from the version in force':' · nothing drafted yet'))+'</div>'+
          (auth&&auth.scope_summary?'<div class="hint">Authorization #'+esc(auth.id)+' covers: '+esc(auth.scope_summary)+'</div>':'')+
          (auth&&auth.program?'<div class="hint">Authorization #'+esc(auth.id)+' is a bug-bounty program: <button class="btn" id="roeFromProgram">Fill from the program</button> suggests its scope, tool rules for what it prohibits and its terms.</div>':'')+
          '<div class="hint">Start from a preset: <select class="f" id="roePreset"><option value="">choose…</option></select> <button class="btn" id="roeFromPreset" disabled>Apply</button> <span id="roePresetHint"></span></div>'+
          '<div class="hint" id="roeFit"></div><div id="roeClauses"></div>'+
          '<div class="hint">Document (the clauses above edit it; it is what gets saved and signed)</div>'+
          '<div class="hint">For host egress, add one operator-reviewed exact hostname and its IPv4 addresses to <span class="mono">scope.dns_pins</span>. Each pin is covered by the signature; imported wildcard scope stays intact and needs a pin for each concrete host.</div>'+
          '<textarea class="f mono" id="roeDoc" rows="12" spellcheck="false">'+esc(draft?roeJSON(draft.document):roeJSON(cur?cur.document:ROE_TEMPLATE))+'</textarea>'+
          '<textarea class="f" id="roeNarr" rows="3" placeholder="narrative: objectives, approach, timing, contacts">'+esc(draft?(draft.narrative||""):"")+'</textarea>'+
          '<div><button class="btn" id="roeSave">Save draft</button></div>'+
        '</div>'+
        (draft?signForm("roe", "Sign v"+draft.version):'');
      }
      if(versions.length){
        body+='<table><thead><tr><th>Version</th><th>Status</th><th>Content hash</th><th>Signed by</th><th>Assurance</th><th>Signed</th></tr></thead><tbody>'+
          versions.map(function(v){
            var cls=v.status==="signed"?"enabled":(v.status==="draft"?"planned":"");
            return '<tr><td class="t-id">v'+esc(v.version)+'</td><td><span class="chip '+cls+'">'+esc(v.status)+'</span></td>'+
              '<td class="mono t-dim" title="'+esc(v.content_hash||"")+'">'+esc(v.content_hash?v.content_hash.slice(0,16)+"…":"—")+'</td>'+
              '<td class="t-dim">'+esc(v.signed_by||"—")+'</td><td>'+(v.assurance?assuranceHTML(v):'<span class="t-faint">—</span>')+'</td>'+
              '<td class="t-faint">'+esc(v.signed_at?fmtDate(v.signed_at):"—")+'</td></tr>';
          }).join("")+'</tbody></table>';
      } else if(!open){
        body+='<div class="empty">No Rules of Engagement were drafted for this engagement.</div>';
      }
      $("engRoE").innerHTML=panel('Rules of Engagement', chip, body);

      if(open) wireClauseEditors(id);
      var saved=draft?roeJSON(draft.document):null, savedNarr=draft?(draft.narrative||""):null;
      var fromProg=$("roeFromProgram");
      if(fromProg) fromProg.onclick=function(){
        if((draft||cur) && !confirm("Replace the document and narrative below with the program's suggestion? Nothing is saved until you save the draft.")) return;
        api("/api/authorizations/"+encodeURIComponent(auth.id)+"/program/roe").then(function(s){
          $("roeDoc").value=JSON.stringify(s.document, null, 2); $("roeNarr").value=s.narrative||"";
          $("roeDoc").dispatchEvent(new Event("input"));
          toast("Filled from the program","review it, save the draft, then sign","info");
        }).catch(function(err){ toast("No suggestion",err.message||String(err),"crit"); });
      };
      if(open) wireRoEPresets(draft||cur);
      var save=$("roeSave");
      if(save) save.onclick=function(){
        var doc; try { doc=JSON.parse($("roeDoc").value); } catch(e){ toast("Not JSON","the document must be a JSON object: "+e.message,"med"); return; }
        save.disabled=true;
        send("PUT","/api/engagements/"+id+"/roe/draft",{document:doc, narrative:$("roeNarr").value}).then(function(d){
          toast("Draft saved","v"+d.version,"info"); loadEngRoE(id, status);
        }).catch(function(err){ toast("Draft not saved",err.message||String(err),"crit"); save.disabled=false; });
      };
      if(draft) wireSignForm("roe", {
        prepare:"/api/engagements/"+id+"/roe/signoff/prepare",
        submit:"/api/engagements/"+id+"/roe/sign",
        check:function(){
          var edited=true; try { edited=roeJSON(JSON.parse($("roeDoc").value))!==saved || $("roeNarr").value!==savedNarr; } catch(e){}
          if(edited) toast("Unsaved changes","save the draft first: signing covers the saved draft","med");
          return !edited;
        },
        confirm:"Sign Rules of Engagement v"+draft.version+"? It takes effect at once: the engagement takes its scope, tool rules and posture"+(status==="planned"?" and becomes active":"")+".",
        done:function(o){ toast("RoE v"+o.roe.version+" "+(o.roe.assurance||"signed"), o.activated?"the engagement is now active":"now in force","info"); router(); }
      });
    });
  }

  // The authorization covering an engagement; while it runs, attach or replace it.
  function loadEngAuth(id, status){
    if(!$("engAuth")) return;
    var running=status==="in_progress"||status==="planned";
    Promise.all([
      api("/api/engagements/"+id+"/authorization").catch(function(){ return null; }),
      running?api("/api/authorizations").catch(function(){ return {items:[]}; }):Promise.resolve({items:[]})
    ]).then(function(res){
      var a=res[0], choices=(res[1].items||[]).filter(function(x){ return x.in_force && !(a && x.id===a.id); });
      var body=a?
        '<div class="kv"><div class="k">Authorization</div><div class="v">#'+esc(a.id)+' · '+esc(a.title)+' <button class="btn" data-authdoc="'+esc(a.id)+'">Document</button></div>'+
        '<div class="k">Client</div><div class="v">'+esc(a.client_name)+'</div>'+
        '<div class="k">Valid</div><div class="v">'+authWindow(a)+'</div>'+
        (a.scope_summary?'<div class="k">Scope</div><div class="v">'+esc(a.scope_summary)+'</div>':'')+
        '<div class="k">Attested</div><div class="v">'+esc(a.attested_by)+' · '+esc(fmtDate(a.attested_at))+'</div>'+
        (a.in_force?'':'<div class="k">Not in force</div><div class="v">'+esc(a.not_in_force_reason)+'</div>')+'</div>'
        :'<div class="empty">No signed client authorization covers this engagement, so exploitation and beacon tests are refused.</div>';
      if(running){
        body+=choices.length?
          '<div class="form"><select id="engAuthSel">'+choices.map(function(x){ return '<option value="'+esc(x.id)+'">#'+esc(x.id)+' · '+esc(x.client_name)+' · '+esc(x.title)+'</option>'; }).join("")+'</select>'+
          '<button class="btn go" id="engAuthAttach">'+(a?'Replace':'Attach')+'</button></div>'
          :'<div class="form"><span class="hint">No '+(a?'other ':'')+'authorization is in force. <a data-go="/authorizations">Record one</a> first.</span></div>';
      }
      $("engAuth").innerHTML=panel('Client authorization', a?authStatus(a):'<span class="chip">none</span>', body);
      var btn=$("engAuthAttach");
      if(btn) btn.onclick=function(){
        var aid=+$("engAuthSel").value;
        if(a && !confirm("Replace authorization #"+a.id+" with #"+aid+" on this engagement?")) return;
        btn.disabled=true;
        send("PUT","/api/engagements/"+id+"/authorization",{authorization_id:aid}).then(function(){
          toast("Authorization attached","#"+aid+" now covers engagement #"+id,"info"); loadEngAuth(id, status);
        }).catch(function(err){ toast("Attach failed",err.message||String(err),"crit"); btn.disabled=false; });
      };
    });
  }

  // viewReport keeps the report's own order: by stored priority, then
  // severity.
  function viewReport(id){
    if(!id){ fail({message:"no engagement"}); return; }
    setCrumb('<a data-go="/engagements/'+esc(id)+'">Engagement #'+esc(id)+'</a> / <b>Report</b>'); loading();
    api("/api/engagements/"+id+"/report").then(function(r){
      var e=r.engagement||{}, sc=r.scope||{}, nar=r.narrative||{};
      var finds=r.findings||[];
      var h=panel('Engagement report — '+esc(e.name||("#"+id)),'<span>generated '+esc(fmtDate(r.generated_at))+'</span>',
        '<div class="kv"><div class="k">Target</div><div class="v">'+esc(e.target||"")+'</div>'+
        '<div class="k">Status</div><div class="v">'+esc(e.status||"")+'</div>'+
        '<div class="k">Started</div><div class="v">'+esc(fmtDate(e.started_at))+'</div>'+
        (e.finished_at?'<div class="k">Finished</div><div class="v">'+esc(fmtDate(e.finished_at))+'</div>':'')+
        '<div class="k">Findings</div><div class="v">'+finds.length+'</div></div>')+reportDocPanel(finds);
      if(nar.executive_summary||nar.methodology||nar.conclusion){
        h+=panel('Narrative','', '<div class="prose">'+
          (nar.executive_summary?'<b>Executive summary</b><p>'+esc(nar.executive_summary)+'</p>':'')+
          (nar.methodology?'<b>Methodology</b><p>'+esc(nar.methodology)+'</p>':'')+
          (nar.conclusion?'<b>Conclusion</b><p>'+esc(nar.conclusion)+'</p>':'')+'</div>');
      }
      if(r.roe){
        var rc=r.roe.current, sup=r.roe.superseded||[];
        h+=panel('Rules of Engagement', rc?'<span class="chip enabled">v'+esc(rc.version)+' in force</span>':'<span class="chip">none signed</span>',
          rc?'<div class="kv"><div class="k">Signed</div><div class="v">v'+esc(rc.version)+' · '+esc(rc.signed_by)+' · '+esc(fmtDate(rc.signed_at))+'</div>'+
            '<div class="k">Content hash</div><div class="v mono">'+esc(rc.content_hash)+'</div>'+
            (sup.length?'<div class="k">Superseded</div><div class="v mono">'+sup.map(function(v){ return 'v'+esc(v.version)+' '+esc((v.content_hash||"").slice(0,16))+'…'; }).join(", ")+'</div>':'')+'</div>'
            :'<div class="empty">'+(r.roe.drafted?'Rules of Engagement were drafted but never signed.':'No signed Rules of Engagement are in force.')+'</div>');
      }
      var inScope=[].concat(sc.cidrs||[]).concat(sc.hostnames||[]).concat(sc.urls||[]);
      h+=panel('Scope','','<div class="kv"><div class="k">In scope</div><div class="v mono">'+(inScope.length?esc(inScope.join(", ")):"—")+'</div>'+
        (sc.out_of_scope&&sc.out_of_scope.length?'<div class="k">Out of scope</div><div class="v mono">'+esc(sc.out_of_scope.join(", "))+'</div>':'')+'</div>');
      var body='';
      if(!finds.length){ body='<div class="empty">No findings to report.</div>'; }
      else { finds.forEach(function(f){
        body+='<div style="padding:14px 16px; border-bottom:1px solid var(--line-soft)">'+
          '<div style="display:flex; gap:10px; align-items:baseline; flex-wrap:wrap"><span class="chip" title="'+esc(f.priority_rationale||"no priority decision is stored")+'">'+esc(f.priority?f.priority.toUpperCase():"not computed")+'</span>'+
          '<span class="sev '+esc((f.severity||"").toLowerCase())+'">'+esc((f.severity||"").toUpperCase())+'</span>'+evidenceGradeChip(f.evidence_grade)+'<b>'+esc(f.title||"")+'</b>'+
          (f.attck_technique_id?'<span class="chip">'+esc(f.attck_technique_id)+'</span>':'')+(f.cvss_score?'<span class="dur">CVSS '+esc(f.cvss_score)+'</span>':'')+
          '<span style="margin-left:auto" class="t-faint mono">'+esc(f.asset||"")+'</span></div>'+
          (f.description?'<p class="t-dim" style="font-size:12.5px; margin:8px 0 4px">'+esc(f.description)+'</p>':'')+
          (f.remediation?'<p class="t-faint" style="font-size:12px; margin:4px 0"><b>Fix:</b> '+esc(f.remediation)+'</p>':'')+
          (f.evidence&&f.evidence.length?'<div class="t-faint" style="font-size:11px; margin-top:6px">'+f.evidence.length+' evidence item(s): '+esc(f.evidence.map(function(x){return (x.tool||"tool")+" "+String(x.sha256||"").slice(0,12);}).join(", "))+'</div>':'')+
          (f.http_exchanges&&f.http_exchanges.length?'<div class="t-faint" style="font-size:11px; margin-top:6px">Captured HTTP: '+f.http_exchanges.map(function(x){
            return '<button class="btn" data-exchange="'+esc(x.sha256)+'">'+(x.tunnelled?esc(x.host)+' (tunnelled)':esc(x.method||"")+' '+esc(x.host)+esc(x.path||"")+(x.status?' → '+esc(x.status):''))+'</button>';
          }).join(" ")+'</div>':'')+
          '</div>';
      }); }
      h+=panel('Findings','<span>'+finds.length+'</span>',body+exchangeDoc("reportHTTPDoc"));
      view().innerHTML=h;
      wireReportDoc(id);
      wireExchanges(view(), "reportHTTPDoc");
    }).catch(fail);
  }

  // wireRoEPresets offers the server's RoE presets: applying one replaces the
  // draft's clauses with the preset's and keeps its scope, which comes from
  // the authorization. Nothing is saved until the draft is.
  function wireRoEPresets(existing){
    var sel=$("roePreset"), btn=$("roeFromPreset");
    if(!sel||!btn) return;
    var presets={};
    api("/api/roe/presets").then(function(d){
      (d.items||[]).forEach(function(p){
        presets[p.name]=p;
        var o=document.createElement("option"); o.value=p.name; o.textContent=p.title||p.name; sel.appendChild(o);
      });
    }).catch(function(){});
    sel.onchange=function(){ var p=presets[sel.value]; btn.disabled=!p; $("roePresetHint").textContent=p?p.description:""; };
    btn.onclick=function(){
      var p=presets[sel.value]; if(!p) return;
      var cur; try { cur=JSON.parse($("roeDoc").value); } catch(e){ cur={}; }
      if(existing && !confirm("Replace the clauses below with the "+(p.title||p.name)+" preset? The scope is kept; nothing is saved until you save the draft.")) return;
      var d=JSON.parse(JSON.stringify(p.document));
      if(cur&&cur.scope) d.scope=cur.scope;
      $("roeDoc").value=JSON.stringify(d, null, 2);
      $("roeDoc").dispatchEvent(new Event("input"));
      toast("Preset applied",(p.title||p.name)+": review it, save the draft, then sign","info");
    };
  }

  // ---------- Outcome ledger and mitigations ----------
  // The outcome ledger is the engagement's structured record: what it produced,
  // at what cost, under which methodology. An open engagement has no ledger
  // (404); a closed one always shows one.
  function loadEngOutcome(id){
    api("/api/engagements/"+id+"/outcome").then(function(o){
      var el=$("engOutcome"); if(!el) return;
      var disp=o.findings_by_disposition||{}, sev=o.findings_by_severity||{}, cost=o.cost||{}, retest=o.retest, cov=o.coverage;
      var counts=function(m){ return Object.keys(m||{}).sort().map(function(k){ return '<span class="chip">'+esc(k)+': '+esc(m[k])+'</span>'; }).join(" "); };
      el.innerHTML=panel('Outcome ledger','<span class="t-faint">computed '+esc(fmtDate(o.computed_at))+(o.recompute_count?' · recomputed '+esc(o.recompute_count)+'x':'')+'</span>'+
        '<button class="btn" id="engRecompute" title="Re-read the current facts; a late change is reflected explicitly">Recompute</button>',
        '<div class="kv">'+
        '<div class="k">Target</div><div class="v">'+esc(o.target||"")+(o.target_version?' <span class="t-faint mono">'+esc(o.target_version)+'</span>':'')+'</div>'+
        '<div class="k">Role / posture</div><div class="v mono">'+esc(o.role_id||"—")+' · '+esc(o.opsec||"—")+'</div>'+
        '<div class="k">Findings</div><div class="v">'+counts(disp)+'</div>'+
        '<div class="k">Severity</div><div class="v">'+counts(sev)+'</div>'+
        '<div class="k">Cost</div><div class="v">'+esc(cost.tool_calls||0)+' tool calls · '+esc(Math.round((cost.tool_duration_ms||0)/1000))+'s</div>'+
        '<div class="k">Priority</div><div class="v">'+counts(o.priority_mix)+'</div>'+
        (cov?'<div class="k">Coverage</div><div class="v">'+esc(cov.detected||0)+' detected / '+esc(cov.techniques||0)+' planned · '+esc(cov.missed||0)+' missed</div>':'')+
        (retest?'<div class="k">Retest</div><div class="v">'+esc(retest.fixed||0)+' fixed · '+esc(retest.still_vulnerable||0)+' still vulnerable · '+esc(retest.regressed||0)+' regressed</div>':'')+
        (o.mitigations?'<div class="k">Mitigations</div><div class="v">'+esc(o.mitigations.validated||0)+' validated · '+esc(o.mitigations.candidate||0)+' candidate · '+esc(o.mitigations.rejected||0)+' rejected</div>':'')+
        '</div>');
      $("engRecompute").onclick=function(){
        var b=this; b.disabled=true;
        send("POST","/api/engagements/"+id+"/outcome/recompute",{}).then(function(){ toast("Recomputed","the ledger now reflects the current facts","info"); loadEngOutcome(id); },
          function(e){ b.disabled=false; toast("Not recomputed",e.message,"crit"); });
      };
    }).catch(function(){ var el=$("engOutcome"); if(el) el.innerHTML=""; });
  }

  // Mitigations: the defensive half. A candidate is validated only by a
  // recorded adjudication (gate 1) and a retest reading fixed (gate 2); the
  // button only re-reads those facts.
  function loadEngMitigations(id){
    api("/api/engagements/"+id+"/mitigations").then(function(d){
      var el=$("engMitigations"); if(!el) return;
      var items=d.mitigations||[];
      var gate=function(name,g){ g=g||{}; return '<div>'+esc(name)+': <span class="chip '+({passed:"enabled",failed:"deny",pending:"planned",not_applicable:""}[g.state]||"")+'">'+esc(g.state||"pending")+'</span>'+(g.detail?' <span class="t-faint">'+esc(g.detail)+'</span>':'')+'</div>'; };
      el.innerHTML=panel('Mitigations','<span>'+items.length+'</span>',
        (items.length?items.map(function(m){
          return '<div class="mit" data-mit="'+esc(m.id)+'" style="padding:10px 16px; border-bottom:1px solid var(--line-soft)">'+
            '<div style="display:flex; gap:10px; align-items:baseline; flex-wrap:wrap"><b>Finding #'+esc(m.finding_id)+'</b>'+
            '<span class="chip">'+esc(m.kind)+'</span><span class="chip '+({validated:"enabled",rejected:"deny"}[m.status]||"planned")+'">'+esc(m.status)+'</span>'+
            (m.cve_id?'<span class="chip mono">'+esc(m.cve_id)+'</span>':'')+'<span style="margin-left:auto" class="t-faint">mitigation #'+esc(m.id)+'</span></div>'+
            (m.remediation_text?'<div class="t-dim" style="font-size:12px; margin:6px 0">'+esc(m.remediation_text)+'</div>':'')+
            gate("Gate 1 · the rule fires",m.gate1)+gate("Gate 2 · the retest reads fixed",m.gate2)+
            (m.status==="candidate"?'<button class="btn" data-miteval="'+esc(m.id)+'" style="margin-top:6px">Re-read the gates</button>':'')+
            '</div>';
        }).join(""):'<div class="empty">No mitigations proposed. An agent composes one with <span class="mono">propose_mitigation</span> for a confirmed finding.</div>'));
      Array.prototype.forEach.call(document.querySelectorAll("[data-miteval]"),function(b){
        b.onclick=function(){
          var mid=b.getAttribute("data-miteval"); b.disabled=true;
          send("POST","/api/mitigations/"+mid+"/evaluate",{}).then(function(m){ toast("Gates re-read","mitigation #"+m.id+" is "+m.status,"info"); loadEngMitigations(id); },
            function(e){ b.disabled=false; toast("Not evaluated",e.message,"crit"); });
        };
      });
    }).catch(function(){ var el=$("engMitigations"); if(el) el.innerHTML=""; });
  }
