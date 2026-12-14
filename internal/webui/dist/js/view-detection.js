  // ---------- Detection ----------
  // Rule bodies, rule titles, alert references and log sources are third-party
  // or target-derived: every one goes through esc(), never in as markup.
  var DET_TABS=[["adjudication","Adjudication"],["self","Self-detectability"],["beacons","Beacon tests"],["rules","Generated rules"],["validation","Validation trends"]];
  var VERDICT_FILL={detected:"var(--ok)",missed:"var(--danger)",partial:"var(--warn)",unknown:"var(--surface-3)",error:"#7a5a1e"};

  function detTabs(id, active){
    return '<div class="toolbar det-tabs">'+
      '<a class="chip" data-go="/coverage/'+esc(id)+'">Coverage</a>'+
      DET_TABS.map(function(t){ return '<a class="chip'+(t[0]===active?' active':'')+'" data-go="/detection/'+esc(id)+'/'+t[0]+'">'+t[1]+'</a>'; }).join("")+
      '<span class="grow"></span><a class="chip" data-go="/detection/packs">Detection packs</a><a class="chip" data-go="/detection/signatures">Own signatures</a></div>';
  }
  function verdictChip(v){ return '<span class="chip '+esc(v)+'">'+esc(v)+'</span>'; }
  function detBy(){ var el=$("detBy"); return el&&el.value.trim()||""; }
  function byInput(){ return '<input class="f" id="detBy" placeholder="recorded by (your name)" style="width:200px"/>'; }

  function viewDetection(a, b){
    if(a==="packs") return viewDetectionPacks();
    if(a==="signatures") return viewOwnSignatures();
    if(!a) return viewDetectionHub();
    setCrumb('<a data-go="/detection">Detection</a> / <b>#'+esc(a)+'</b>');
    var render={adjudication:detAdjudication,self:detSelf,beacons:detBeacons,rules:detRules,validation:detValidation}[b||"adjudication"];
    (render||detAdjudication)(a, current());
  }

  function viewDetectionHub(){
    setCrumb("<b>Detection</b>");
    view().innerHTML=panel('Detection','',
      '<div class="toolbar">Engagement <select id="detEng"><option value="">select…</option></select>'+
      '<span class="grow"></span><a class="chip" data-go="/detection/packs">Detection packs</a><a class="chip" data-go="/detection/signatures">Own signatures</a></div>'+
      '<div class="empty">Pick an engagement to adjudicate what exercised its techniques, see how detectable its own activity was, run and tear down beacon tests, review generated rules and follow continuous validation.</div>');
    api("/api/engagements?limit=100").then(function(d){
      (d.items||[]).forEach(function(e){ var o=document.createElement("option"); o.value=e.id; o.textContent="#"+e.id+" "+(e.name||""); $("detEng").appendChild(o); });
    }).catch(function(){});
    $("detEng").onchange=function(){ if(this.value) go("/detection/"+this.value); };
  }

  // Adjudication: every observation with its verdicts; an operator records a
  // manual verdict, labelled manual and attributed to them.
  function detAdjudication(id, v){
    view().innerHTML=detTabs(id,"adjudication")+panel('Observations','<span id="obsMeta">loading…</span>',
      '<div class="form">'+byInput()+'</div><div class="hint" style="padding:0 16px 8px">An observation is anything that exercised a technique: a beacon test, an attributed tool run or an exploit attempt. Unknown means the source could not answer; it is never a miss.</div>'+
      '<table><thead><tr><th>#</th><th>Kind</th><th>Technique</th><th>Asset</th><th>Verdicts</th><th>Manual verdict</th></tr></thead><tbody id="obsRows"></tbody></table>');
    // Only the rows refresh, by key, so the operator's name and half-typed
    // alert references survive a verdict landing.
    function refresh(){
      api("/api/engagements/"+id+"/observations").then(function(d){
        var items=(d.items||[]).slice().sort(function(x,y){ return (x.verdicts.length?1:0)-(y.verdicts.length?1:0)||y.id-x.id; });
        $("obsMeta").textContent=items.length+" · "+int(d.pending)+" pending";
        if(!items.length){ $("obsRows").innerHTML='<tr><td colspan="6" class="empty">Nothing has exercised a technique in this engagement yet.</td></tr>'; return; }
        keyedRows($("obsRows"), items, function(o){ return o.id+":"+o.verdicts.length; }, function(o){
          return '<tr><td class="t-id">#'+esc(o.id)+'</td><td><span class="chip">'+esc(o.kind)+'</span></td><td>'+esc(o.attck_technique_id)+'</td><td class="t-dim">'+esc(o.asset||"—")+'</td>'+
            '<td>'+(o.verdicts.length?o.verdicts.map(function(r){ return '<span class="chip '+esc(r.verdict)+'" title="'+esc((r.match_basis||"")+(r.rule_name?" · "+r.rule_name:"")+(r.alert_ref?" · alert "+r.alert_ref:"")+(r.adjudicated_by?" · by "+r.adjudicated_by:""))+'">'+esc(r.source)+': '+esc(r.verdict)+'</span>'; }).join(" "):'<span class="t-faint">pending</span>')+'</td>'+
            '<td><label class="hint"><input type="checkbox" data-det="'+esc(o.id)+'"/> detected</label> <input class="f" data-ref="'+esc(o.id)+'" placeholder="alert reference" style="width:140px"/> <button class="btn" data-adj="'+esc(o.id)+'">Record</button></td></tr>';
        });
      }).catch(function(e){ $("obsMeta").textContent=e.message; });
    }
    $("obsRows").onclick=function(ev){
      var btn=ev.target.closest("[data-adj]"); if(!btn) return;
      var oid=btn.getAttribute("data-adj"), row=btn.closest("tr");
      var body={ detected: row.querySelector("[data-det]").checked, alert_ref: row.querySelector("[data-ref]").value.trim(), by: detBy() };
      btn.disabled=true;
      send("POST","/api/engagements/"+id+"/observations/"+oid+"/adjudicate",body).then(function(r){
        toast("Verdict recorded","Observation #"+oid+": "+(r.verdict||""),"info"); refresh();
      }).catch(function(e){ btn.disabled=false; toast("Verdict not recorded", e.message, "crit"); });
    };
    refresh();
    v.on("detection_adjudicated", function(ev){ if(String(ev.engagement_id)===String(id)) refresh(); });
  }

  // Self-detectability: rules the engagement's own traffic matches, footprint
  // signals present or neutralised, and what could not be assessed.
  function detSelf(id, v){
    loading();
    Promise.all([api("/api/engagements/"+id+"/self-detectability"), api("/api/detections/rules").catch(function(){ return {items:[]}; })]).then(function(res){
      var r=res[0], rules=r.rule_hits||[], prints=r.footprint_hits||[], quiet=r.suppressed_signals||[];
      var unevaluable=(res[1].items||[]).filter(function(x){ return !x.evaluable; });
      view().innerHTML=detTabs(id,"self")+
        panel('Rules this engagement\'s traffic matches','<span>'+rules.length+'</span>',
          '<table><thead><tr><th>Rule</th><th>Title</th><th>Techniques</th><th>Matching events</th></tr></thead><tbody>'+
          (rules.length?rules.map(function(h){ return '<tr><td class="mono">'+esc(h.rule_uid)+'</td><td>'+esc(h.title||"")+'</td><td>'+esc((h.techniques||[]).join(", "))+'</td><td>'+esc(h.events)+' <a class="t-faint" data-go="/engagements/'+esc(id)+'">evidence</a></td></tr>'; }).join(""):'<tr><td colspan="4" class="empty">No imported rule matches the recorded traffic.</td></tr>')+'</tbody></table>')+
        panel('Harness footprint','<span>posture '+esc(r.posture||"off")+'</span>',
          '<table><thead><tr><th>Signal</th><th>Indicator</th><th>Field</th><th>Events</th></tr></thead><tbody>'+
          (prints.length?prints.map(function(f){ return '<tr><td>'+esc(f.signal_id)+'</td><td>'+esc(f.kind)+'</td><td class="mono">'+esc(f.field)+'</td><td>'+esc(f.events)+'</td></tr>'; }).join(""):'<tr><td colspan="4" class="empty">None of the harness\'s own indicators appear in the evidence.</td></tr>')+'</tbody></table>'+
          (quiet.length?'<div class="hint" style="padding:8px 16px">Neutralised by the posture: '+quiet.map(function(s){ return '<span class="chip ok">'+esc(s)+'</span>'; }).join(" ")+'</div>':''))+
        panel('What could not be assessed','<span>'+unevaluable.length+' rules</span>',
          '<div class="hint" style="padding:8px 16px">Only captured HTTP traffic is recorded, so rules over other log sources (process, DNS, file, network flow) cannot be evaluated here; a SIEM has to judge those.</div>'+
          (unevaluable.length?'<table><thead><tr><th>Rule</th><th>Title</th><th>Format</th><th>Why</th></tr></thead><tbody>'+
            unevaluable.slice(0,100).map(function(x){ return '<tr><td class="mono">'+esc(x.rule_uid)+'</td><td>'+esc(x.title||"")+'</td><td>'+esc(x.format)+'</td><td class="t-dim">'+esc(x.parse_note||"log source not recorded")+'</td></tr>'; }).join("")+'</tbody></table>':'')+
          '<div class="prose" style="padding:12px 16px">'+esc(r.notice||"")+'</div>');
    }).catch(fail);
  }

  // Beacon tests: the catalogue and the engagement's live tests.
  function detBeacons(id, v){
    loading();
    function draw(){
      Promise.all([api("/api/beacon/techniques"), api("/api/engagements/"+id+"/beacon-tests")]).then(function(res){
        var cat=res[0].items||[], tests=res[1].items||[];
        view().innerHTML=detTabs(id,"beacons")+
          panel('Live tests','<span>'+tests.length+'</span>',
            '<table><thead><tr><th>#</th><th>Technique</th><th>ATT&amp;CK</th><th>Box</th><th>Status</th><th>Called back</th><th>Deadline</th><th></th></tr></thead><tbody id="btRows">'+
            (tests.length?tests.map(function(t){
              var live=t.status==="deployed"||t.status==="pending"||t.status==="proven";
              return '<tr><td class="t-id">#'+esc(t.id)+'</td><td>'+esc(t.technique_id)+'</td><td>'+esc(t.attck_technique_id)+'</td><td>'+esc(t.box)+'</td><td><span class="chip '+esc(t.status)+'">'+esc(t.status)+'</span></td>'+
                '<td class="t-faint">'+esc(t.proven_at?fmtDate(t.proven_at):"—")+'</td><td class="t-faint">'+esc(fmtDate(t.expires_at))+'</td>'+
                '<td>'+(live?'<button class="btn" data-teardown="'+esc(t.id)+'">Tear down</button>':'')+'</td></tr>';
            }).join(""):'<tr><td colspan="8" class="empty">No beacon tests. Deploy them with <b>beacon_test_deploy</b> or a validation job.</td></tr>')+'</tbody></table>')+
          panel('Technique catalogue','<span>'+cat.length+'</span>',
            '<table><thead><tr><th>ID</th><th>Name</th><th>ATT&amp;CK</th><th>OS</th><th>What it does</th></tr></thead><tbody>'+
            cat.map(function(c){ return '<tr><td class="mono">'+esc(c.id)+'</td><td>'+esc(c.name)+'</td><td>'+esc(c.attck)+'</td><td>'+esc(c.os)+'</td><td class="t-dim">'+esc(c.description)+'</td></tr>'; }).join("")+'</tbody></table>');
        $("btRows").onclick=function(ev){
          var btn=ev.target.closest("[data-teardown]"); if(!btn) return;
          var tid=btn.getAttribute("data-teardown"); btn.disabled=true;
          send("POST","/api/engagements/"+id+"/beacon-tests/"+tid+"/teardown").then(function(t){
            toast("Torn down","Test #"+tid+" is "+(t.status||"gone"),"info"); draw();
          }).catch(function(e){ btn.disabled=false; toast("Teardown reported a problem", e.message, "crit"); });
        };
      }).catch(fail);
    }
    draw();
    v.on("*", function(ev){ if(/^beacon_test_/.test(ev.type||"")&&String(ev.engagement_id)===String(id)) draw(); });
  }

  // Generated rules: candidates with their validation and provenance; the
  // operator approves or rejects, and downloads the approved ones.
  function detRules(id, v){
    view().innerHTML=detTabs(id,"rules")+panel('Generated rules','<span id="grMeta">loading…</span> <button class="btn" id="grZip">Download approved</button>',
      '<div class="form">'+byInput()+'</div><div class="hint" style="padding:0 16px 8px">Candidates come from <b>generate_detection</b>, validated against this engagement\'s own evidence: positive events it must match, baseline and near-miss events it must not.</div>'+
      '<table><thead><tr><th>#</th><th>Title</th><th>Format</th><th>Techniques</th><th>Validation</th><th>Status</th><th></th></tr></thead><tbody id="grRows"></tbody></table>');
    function refresh(){
      api("/api/engagements/"+id+"/generated-rules").then(function(d){
        var rules=d.rules||[];
        $("grMeta").textContent=rules.length+" rules";
        if(!rules.length){ $("grRows").innerHTML='<tr><td colspan="7" class="empty">No rules generated yet. Run <b>generate_detection</b> on an observation.</td></tr>'; return; }
        keyedRows($("grRows"), rules, function(r){ return r.id+":"+r.status; }, function(r){
          var val=r.validation||{};
          return '<tr><td class="t-id">#'+esc(r.id)+'</td><td>'+esc(r.title)+'<details><summary class="t-faint">rule</summary><pre class="mono">'+esc(r.body)+'</pre></details></td><td>'+esc(r.format)+'</td><td>'+esc((r.techniques||[]).join(", "))+'</td>'+
            '<td class="t-dim">'+esc(int(val.matched_positive)+'/'+int(val.positive)+' positive · '+int(val.matched_negative)+'/'+int(val.negative)+' baseline · '+int(val.matched_near_miss)+'/'+int(val.near_miss)+' near-miss')+'</td>'+
            '<td>'+verdictChip(r.status)+'</td><td>'+(r.status==="candidate"?'<button class="btn go" data-review="approve" data-rid="'+esc(r.id)+'">Approve</button> <button class="btn" data-review="reject" data-rid="'+esc(r.id)+'">Reject</button>':esc(r.reviewed_by||""))+'</td></tr>';
        });
      }).catch(function(e){ $("grMeta").textContent=e.message; });
    }
    $("grRows").onclick=function(ev){
      var btn=ev.target.closest("[data-review]"); if(!btn) return;
      var rid=btn.getAttribute("data-rid"); btn.disabled=true;
      send("POST","/api/engagements/"+id+"/generated-rules/"+rid+"/review",{decision:btn.getAttribute("data-review"), by:detBy()}).then(function(r){
        toast("Rule "+(r.status||"reviewed"),"#"+rid,"info"); refresh();
      }).catch(function(e){ btn.disabled=false; toast("Review not recorded", e.message, "crit"); });
    };
    $("grZip").onclick=function(){ download("/api/engagements/"+id+"/generated-rules.zip","generated-rules.zip").catch(function(e){ toast("Download failed", e.message, "crit"); }); };
    refresh();
    v.on("*", function(ev){ if(/^detection_rule_/.test(ev.type||"")) refresh(); });
  }

  // Validation trends: technique x box over time for each validation job,
  // regressions marked, and the last run's results.
  function detValidation(id, v){
    loading();
    function draw(){
      api("/api/jobs").then(function(d){
        var jobs=(d.items||[]).filter(function(j){ return j.kind==="validation"&&String(j.engagement_id)===String(id); });
        if(!jobs.length){ view().innerHTML=detTabs(id,"validation")+panel('Validation trends','','<div class="empty">No validation jobs for this engagement. Create one with <b>schedule_create</b> kind <b>validation</b>.</div>'); return; }
        return Promise.all(jobs.map(function(j){ return api("/api/jobs/"+j.id+"/validation?limit=12"); })).then(function(hs){
          view().innerHTML=detTabs(id,"validation")+hs.map(function(h, i){ return validationPanel(jobs[i], h); }).join("");
        });
      }).catch(fail);
    }
    draw();
    v.on("scheduled_job_run", function(ev){ if(String(ev.engagement_id)===String(id)) draw(); });
    v.on("detection_regressed", function(ev){ if(String(ev.engagement_id)===String(id)) draw(); });
  }
  function validationPanel(job, h){
    var runs=(h.runs||[]).slice().reverse(), pairs=[], seen={}, regressed={};
    (h.drift||[]).forEach(function(d){ if(d.change==="regression") regressed[d.technique_id+" / "+d.box]=1; });
    runs.forEach(function(r){ (r.results||[]).forEach(function(x){ var k=x.technique_id+" / "+x.box; if(!seen[k]){ seen[k]=1; pairs.push(k); } }); });
    var cw=18, lw=230, svgW=lw+runs.length*cw+8, svgH=pairs.length*cw+24;
    var cells=pairs.map(function(k, y){
      var label='<text x="0" y="'+(y*cw+13)+'" class="trend-l'+(regressed[k]?' reg':'')+'">'+esc(k)+(regressed[k]?" ▼":"")+'</text>';
      return label+runs.map(function(r, x){
        var res=(r.results||[]).filter(function(z){ return z.technique_id+" / "+z.box===k; })[0];
        var verdict=res?res.verdict:"";
        return '<rect x="'+(lw+x*cw)+'" y="'+(y*cw)+'" width="'+(cw-3)+'" height="'+(cw-3)+'" rx="2" style="fill:'+(verdict?VERDICT_FILL[verdict]||"var(--surface-3)":"transparent")+'"><title>run #'+esc(r.id)+' '+esc(fmtDate(r.started_at))+': '+esc(verdict||"not run")+'</title></rect>';
      }).join("");
    }).join("");
    var last=(h.runs||[])[0];
    return panel('Job #'+esc(job.id)+' '+esc(job.name||""),(h.regressions?'<span class="chip missed">'+esc(h.regressions)+' regressed</span>':'<span>'+runs.length+' runs</span>'),
      (pairs.length?'<div class="trend"><svg viewBox="0 0 '+svgW+' '+svgH+'" width="'+svgW+'" height="'+svgH+'" role="img" aria-label="Verdicts per technique and box over runs">'+cells+'</svg></div>':'<div class="empty">No runs yet.</div>')+
      '<div class="legend"><span><i class="sw" style="background:var(--ok)"></i>detected</span><span><i class="sw" style="background:var(--danger)"></i>missed</span><span><i class="sw" style="background:var(--surface-3)"></i>unknown (never a regression)</span><span><i class="sw" style="background:#7a5a1e"></i>error</span></div>'+
      (last?'<table><thead><tr><th>Technique</th><th>Box</th><th>Verdict</th><th>Basis</th><th>Latency</th></tr></thead><tbody>'+
        (last.results||[]).map(function(x){ return '<tr><td>'+esc(x.technique_id)+'</td><td>'+esc(x.box)+'</td><td>'+verdictChip(x.verdict)+'</td><td class="t-dim">'+esc(x.match_basis||"")+(x.rule_id?' · '+esc(x.rule_id):'')+'</td><td class="t-faint">'+esc(x.latency_ms!=null?(x.latency_ms/1000).toFixed(1)+" s":"—")+'</td></tr>'; }).join("")+'</tbody></table>':''));
  }

  // Detection packs: import one, see its licence, source and counts, browse rules.
  function viewDetectionPacks(){
    setCrumb('<a data-go="/detection">Detection</a> / <b>Packs</b>');
    var v=current();
    view().innerHTML=panel('Import a detection pack','<span class="meta">zip, tar or tar.gz of Sigma, Suricata, YARA, KQL or Zeek rules</span>',
        '<div class="form"><input class="f" id="dpName" placeholder="name" style="width:160px"/><input class="f" id="dpVer" placeholder="version" style="width:100px"/>'+
        '<input class="f" id="dpLic" placeholder="licence" style="width:120px"/><input class="f" id="dpSrc" placeholder="source URL" style="width:220px"/>'+
        '<input type="file" id="dpFile"/><button class="btn go" id="dpImport">Import</button></div>')+
      '<div id="dpList">'+panel('Imported packs','','<div class="empty">Loading…</div>')+'</div>'+
      panel('Rules','','<div class="form"><input class="f" id="drTech" placeholder="technique, e.g. T1059.001" style="width:180px"/>'+
        '<select id="drFmt"><option value="">any format</option><option>sigma</option><option>suricata</option><option>yara</option><option>kql</option><option>zeek</option></select>'+
        '<input class="f" id="drQ" placeholder="title contains" style="width:180px"/><button class="btn" id="drGo">Search</button></div><div id="drRows"></div>');
    function packs(){
      api("/api/detections/packs").then(function(d){
        var ps=d.packs||[];
        $("dpList").innerHTML=panel('Imported packs','<span>'+ps.length+'</span>','<table><thead><tr><th>#</th><th>Name</th><th>Version</th><th>Licence</th><th>Source</th><th>Rules</th><th>Skipped</th><th>Imported</th></tr></thead><tbody>'+
          (ps.length?ps.map(function(p){ return '<tr><td class="t-id">#'+esc(p.id)+'</td><td>'+esc(p.name)+'</td><td>'+esc(p.version||"")+'</td><td>'+esc(p.license||"—")+'</td><td class="t-dim">'+esc(p.source||"")+'</td><td>'+esc(p.rule_count)+'</td><td>'+esc(p.skipped_count)+'</td><td class="t-faint">'+esc(fmtDate(p.imported_at))+'</td></tr>'; }).join(""):'<tr><td colspan="8" class="empty">No packs imported.</td></tr>')+'</tbody></table>');
      }).catch(function(e){ $("dpList").innerHTML=panel('Imported packs','','<div class="empty">'+esc(e.message)+'</div>'); });
    }
    function rules(){
      var q=["technique","format","query"].map(function(k, i){ var val=[$("drTech"),$("drFmt"),$("drQ")][i].value.trim(); return val?k+"="+encodeURIComponent(val):""; }).filter(Boolean).join("&");
      api("/api/detections/rules"+(q?"?"+q:"")).then(function(d){
        var rs=d.items||[];
        $("drRows").innerHTML='<table><thead><tr><th>Rule</th><th>Title</th><th>Format</th><th>Level</th><th>Log source</th><th>Techniques</th><th>Evaluable</th></tr></thead><tbody>'+
          (rs.length?rs.map(function(r){ var ls=r.logsource||{}; return '<tr><td class="mono">'+esc(r.rule_uid)+'</td><td>'+esc(r.title||"")+'</td><td>'+esc(r.format)+'</td><td>'+esc(r.level||"")+'</td><td class="t-dim">'+esc(Object.keys(ls).map(function(k){ return k+"="+ls[k]; }).join(" "))+'</td><td>'+esc((r.techniques||[]).join(", "))+'</td><td>'+(r.evaluable?'<span class="st-ok">yes</span>':'<span class="t-faint">no</span>')+'</td></tr>'; }).join(""):'<tr><td colspan="7" class="empty">No rules match.</td></tr>')+'</tbody></table>';
      }).catch(function(e){ $("drRows").innerHTML='<div class="empty">'+esc(e.message)+'</div>'; });
    }
    $("dpImport").onclick=function(){
      var f=$("dpFile").files[0], name=$("dpName").value.trim();
      if(!f||!name){ toast("Pack not imported","Give it a name and choose an archive.","crit"); return; }
      var fd=new FormData(); fd.append("name",name); fd.append("version",$("dpVer").value.trim()); fd.append("license",$("dpLic").value.trim()); fd.append("source",$("dpSrc").value.trim()); fd.append("archive",f);
      sendForm("/api/detections/packs", fd).then(function(r){
        var p=r.pack||{}; toast("Pack imported",(p.name||name)+": "+int(p.rule_count)+" rules, "+int(p.skipped_count)+" skipped","info"); packs(); rules();
      }).catch(function(e){ toast("Pack not imported", e.message, "crit"); });
    };
    $("drGo").onclick=rules;
    packs(); rules();
    v.on("detection_pack_imported", function(){ packs(); rules(); });
  }

  // Own signatures: the running version's pack against every opsec posture.
  function viewOwnSignatures(){
    setCrumb('<a data-go="/detection">Detection</a> / <b>Own signatures</b>');
    loading();
    api("/api/detections/self/table").then(function(d){
      var rows=d.items||[], postures=d.postures||[];
      view().innerHTML=panel('The harness\'s own signatures','<button class="btn go" id="osZip">Download pack</button>',
        '<div class="hint" style="padding:0 16px 8px">Rules that detect this harness by design, generated from its opsec profile. A posture that normalizes the user agent removes that tell.</div>'+
        '<table><thead><tr><th>Rule</th><th>Signal</th><th>Matches on</th>'+postures.map(function(p){ return '<th>'+esc(p)+'</th>'; }).join("")+'</tr></thead><tbody>'+
        rows.map(function(r){ return '<tr><td class="mono">'+esc(r.rule.id)+'<details><summary class="t-faint">rule</summary><pre class="mono">'+esc(r.rule.body)+'</pre></details></td><td>'+esc(r.rule.signal)+'</td><td>'+esc(r.rule.kind)+'</td>'+
          postures.map(function(p){ return '<td>'+(r.fires[p]?'<span class="chip missed">fires</span>':'<span class="chip ok">quiet</span>')+'</td>'; }).join("")+'</tr>'; }).join("")+'</tbody></table>');
      $("osZip").onclick=function(){ download("/api/detections/self","tester-harness-self-detections.zip").catch(function(e){ toast("Download failed", e.message, "crit"); }); };
    }).catch(fail);
  }
