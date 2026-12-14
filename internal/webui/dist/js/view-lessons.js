  // ---------- Research loop: lessons + methodology ----------
  // The loop's control surface: candidates with the evidence that derived them,
  // the methodology diff they would apply, the held-out card that must show
  // non-inferiority, and the signed adopt/reject/rollback actions. A lesson
  // cannot be adopted here without both benchmark runs and a signature by an
  // identity other than the proposer — the server enforces the same rule.
  function viewLessons(){
    var viewState=current();
    var capLater=null;
    viewState.on("*", function(ev){
      if(!/^capability_/.test(ev.type||"")) return;
      clearTimeout(capLater); capLater=setTimeout(function(){ if(viewState.alive()) router(); }, 250);
    });
    setCrumb("<b>Research loop</b>"); loading();
    Promise.all([
      api("/api/lessons?limit=100").catch(function(e){ return {lessons:[], error:e.message}; }),
      api("/api/methodology").catch(function(e){ return {surfaces:{}, error:e.message}; }),
      api("/api/benchmarks/runs?limit=100&partition=held_out").catch(function(){ return {runs:[]}; }),
      api("/api/capabilities?limit=50").catch(function(e){ return {revisions:[], active:[], error:e.message}; })
    ]).then(function(r){
      var d=r[0]||{}, lessons=d.lessons||[], m=r[1]||{}, runs=(r[2]||{}).runs||[];
      var caps=r[3]||{}, capRevs=caps.revisions||[];
      var enabled=d.learning_enabled||false;
      var surfaces=m.surfaces||{};
      var activeRows=Object.keys(surfaces).sort().map(function(s){
        var v=surfaces[s];
        return '<tr><td class="mono">'+esc(s)+'</td><td><span class="chip enabled">v'+esc(v.version)+'</span></td><td class="t-faint">'+esc(fmtDate(v.adopted_at||v.created_at))+'</td></tr>';
      }).join("");
      view().innerHTML=
        panel('Learning','<span class="chip '+(enabled?"enabled":"deny")+'">'+(enabled?"on":"off (HARNESS_LEARNING)")+'</span> <button class="btn" id="lessonDerive">Derive now</button>',
          '<div class="hint" style="padding:10px 16px">Live work proposes; only a held-out benchmark run and one signed adoption by a different operator may change a methodology version. The edit budget is 5 adoptions per 24h.</div>'+
          '<div class="tunable" style="padding:0 16px 12px">'+(m.tunable||[]).map(function(s){ return '<span class="chip">'+esc(s)+'</span>'; }).join(" ")+
          '<div class="t-faint" style="margin-top:6px">Never in the search space: '+esc((m.immutable||[]).join(", "))+'</div></div>'+
          '<table><thead><tr><th>Surface</th><th>Active</th><th>Since</th></tr></thead><tbody>'+
          (activeRows||'<tr><td colspan="3" class="empty">Methodology is not seeded yet.</td></tr>')+'</tbody></table>')+
        (d.error?'<div class="panel"><div class="empty">'+esc(d.error)+'</div></div>':'')+
        capabilityPanel(capRevs, caps.error)+
        panel('Lesson candidates','<span>'+lessons.length+'</span>',
          '<div class="tablewrap"><table><thead><tr><th>Lesson</th><th>Surface</th><th>Status</th><th>Change</th><th>Evidence</th><th></th></tr></thead><tbody>'+
          (lessons.length?lessons.map(function(l){
            var chg=esc(JSON.stringify(l.proposed_change||{}));
            return '<tr><td class="t-id">#'+esc(l.id)+'<div class="t-faint mono">'+esc((l.cue||"")+" · by "+ (l.proposed_by||""))+'</div></td>'+
              '<td class="mono">'+esc(l.surface)+'</td><td><span class="chip '+lessonChip(l.status)+'">'+esc(l.status)+'</span></td>'+
              '<td class="mono" style="max-width:280px; overflow:hidden; text-overflow:ellipsis">'+esc(l.proposed_change?(JSON.stringify(l.proposed_change)):"")+'</td>'+
              '<td class="t-dim" style="max-width:280px">'+esc(lessonEvidence(l))+'</td>'+
              '<td><button class="btn" data-lesson="'+esc(l.id)+'">Open</button></td></tr>';
          }).join(""):'<tr><td colspan="6" class="empty">No candidates yet. Derive from closed engagements; a class recorded repeatedly with no attention is a demotion candidate.</td></tr>')+
          '</tbody></table></div>')+
        '<div id="lessonDetail"></div>';
      $("lessonDerive").onclick=function(){
        var btn=this; btn.disabled=true;
        send("POST","/api/lessons/derive",{}).then(function(res){
          toast("Derived", (res.count||0)+" candidate(s) from closed engagements", "info");
          btn.disabled=false; router();
        }, function(e){ btn.disabled=false; toast("Not derived", e.message, "crit"); });
      };
      wireLessonRows(lessons, runs, enabled);
      wireCapabilityRollback();
    }).catch(fail);
  }

  // capabilityPanel is the hot-reloadable capability layer: active and staged
  // revisions with their diff and provenance; rollback is operator-only.
  function capabilityPanel(revisions, err){
    var rows=revisions.map(function(c){
      var prov=c.provenance||{};
      var chip=c.status==="active"?"enabled":(c.status==="staged"?"warn":(c.status==="failed"||c.status==="rejected"?"deny":"planned"));
      return '<tr><td class="t-id">#'+esc(c.id)+'</td><td class="mono">'+esc(c.kind)+' / '+esc(c.name)+'</td>'+
        '<td><span class="chip '+chip+'">'+esc(c.status)+'</span></td>'+
        '<td>'+(c.behavior_changing?'<span class="chip ask">behaviour</span>':'<span class="chip planned">docs</span>')+'</td>'+
        '<td class="t-dim">'+(prov.lesson_id?'lesson #'+esc(prov.lesson_id):'engagement #'+esc(prov.engagement_id||"—"))+'</td>'+
        '<td class="t-faint mono" style="font-size:11px; max-width:240px; overflow:hidden; text-overflow:ellipsis">'+esc(c.diff||"")+'</td>'+
        '<td>'+(c.status==="active"?'<button class="btn" data-cap-rollback="'+esc(c.id)+'">Roll back</button>':'')+'</td></tr>';
    }).join("");
    return panel('Capability layer','<span class="t-faint">data-only tool metadata, skill docs and prompt fragments; reload/rollback are operator-signed</span>',
      (err?'<div class="empty">'+esc(err)+'</div>':'')+
      '<div class="tablewrap"><table><thead><tr><th>Rev</th><th>Capability</th><th>Status</th><th>Change</th><th>Provenance</th><th>Diff</th><th></th></tr></thead><tbody>'+
      (rows||'<tr><td colspan="7" class="empty">No capability revisions yet. An agent stages one with stage_capability_revision after a confirmed lesson or closed outcome; staged revisions wait in the Inbox.</td></tr>')+
      '</tbody></table></div>');
  }
  function wireCapabilityRollback(){
    Array.prototype.forEach.call(document.querySelectorAll("[data-cap-rollback]"), function(btn){
      btn.onclick=function(){
        var id=btn.getAttribute("data-cap-rollback");
        if(!confirm("Roll back capability revision #"+id+"? The previous revision (or the built-in capability) takes over at once.")) return;
        send("POST","/api/capabilities/"+id+"/rollback",{by:"operator"}).then(function(){
          toast("Rolled back","revision #"+id,"info"); router();
        }, function(e){ toast("Not rolled back", e.message, "crit"); });
      };
    });
  }

  // lessonChip maps a lesson status to the existing chip colour.
  function lessonChip(s){
    return {candidate:"planned", proposed:"warn", adopted:"enabled", rejected:"deny", rolled_back:"planned"}[s]||"";
  }
  function lessonEvidence(l){
    var e=l.evidence||{};
    return e.explanation||e.rule||"";
  }

  // wireLessonRows opens a lesson's detail card: the change, the evidence, the
  // held-out comparison and the decide actions.
  function wireLessonRows(lessons, runs, enabled){
    var byId={}; lessons.forEach(function(l){ byId[l.id]=l; });
    Array.prototype.forEach.call(document.querySelectorAll("[data-lesson]"),function(btn){
      btn.onclick=function(){ lessonDetail(byId[btn.getAttribute("data-lesson")], runs, enabled); };
    });
  }

  function lessonDetail(l, runs, enabled){
    if(!l) return;
    var box=$("lessonDetail"); if(!box) return;
    var open=l.status==="candidate"||l.status==="proposed";
    var chg='<pre class="mono" style="white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px">'+esc(JSON.stringify(l.proposed_change||{},null,2))+'</pre>';
    var ev='<pre class="mono" style="white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px">'+esc(JSON.stringify(l.evidence||{},null,2))+'</pre>';
    var opts=runs.map(function(x){ return '<option value="'+esc(x.id)+'">#'+esc(x.id)+' '+esc((x.card||{}).target||"")+' v'+esc((x.card||{}).methodology_version||0)+'</option>'; }).join("");
    var bench='';
    if(open){
      bench=panel('Held-out benchmark evidence','',
        '<div class="hint" style="padding:10px 16px">Both runs must be like-for-like (same target, archetype, seed and budget), the candidate at v'+esc((l.baseline_version||0)+1)+' and the baseline at v'+esc(l.baseline_version||0)+', and the comparison non-inferior. The card is shown here before anything can be signed.</div>'+
        '<div class="form" style="padding:10px 16px"><select class="f" id="lessonRun">'+(opts?'<option value="">candidate run…</option>'+opts:'<option value="">no held-out runs</option>')+'</select>'+
        '<select class="f" id="lessonBase">'+(opts?'<option value="">baseline run…</option>'+opts:'<option value="">no held-out runs</option>')+'</select>'+
        '<button class="btn" id="lessonCard">View score card</button></div>'+
        '<div class="form" style="padding:10px 16px; align-items:flex-start">'+signForm("lesson-"+l.id,"Adopt (signed)","what you checked on the score card")+'</div>')+
        panel('Reject','',
          '<div class="form" style="padding:10px 16px"><input class="f" id="lessonWhy" placeholder="rationale (recorded)" style="width:420px"/>'+
          '<button class="btn" id="lessonReject">Reject</button></div>');
    }
    box.innerHTML=panel('Lesson #'+esc(l.id)+' — '+esc(l.surface),'<span class="chip '+lessonChip(l.status)+'">'+esc(l.status)+'</span>',
      '<div class="kv"><div class="k">Cue</div><div class="v mono">'+esc(l.cue||"")+'</div>'+
      '<div class="k">Proposed by</div><div class="v">'+esc(l.proposed_by||"")+'</div>'+
      '<div class="k">Baseline</div><div class="v">v'+esc(l.baseline_version||0)+(l.adopted_version?' → v'+esc(l.adopted_version):"")+'</div>'+
      (l.decided_by?'<div class="k">Decided by</div><div class="v">'+esc(l.decided_by)+' · '+esc(l.rationale||"")+'</div>':'')+
      '<div class="k">Evidence</div><div class="v">'+esc(lessonEvidence(l))+'</div></div>')+'<div id="lessonCardOut2"></div>'+bench;
    if(l.status==="adopted"){
      box.innerHTML+=panel('Roll back','',
        '<div class="form" style="padding:10px 16px"><span class="t-dim">Undo the version bump; the adopted version stays in the history.</span><button class="btn" id="lessonRollback">Roll back to v'+esc(l.baseline_version)+'</button></div>');
      $("lessonRollback").onclick=function(){ decide("POST","/api/lessons/"+l.id+"/rollback",{by:"operator"},"Rollback"); };
    }
    if(open){
      var runSel=$("lessonRun"), baseSel=$("lessonBase");
      $("lessonCard").onclick=function(){
        var id=runSel.value; if(!id){ toast("Pick a run","a held-out candidate run is required","med"); return; }
        api("/api/benchmarks/runs/"+id).then(function(run){
          var c=run.card||{};
          $("lessonCardOut2").innerHTML=panel('Candidate card #'+esc(run.id),'<span class="chip">'+esc(c.partition||"")+'</span>',
            '<table><thead><tr><th>Metric</th><th>Value</th><th>Ratio</th><th>Detail</th></tr></thead><tbody>'+
            (c.metrics||[]).map(function(m){
              var v=m.applicable?esc(m.numerator)+" / "+esc(m.denominator):"not applicable";
              return '<tr><td class="mono">'+esc(m.key)+'</td><td>'+v+'</td><td class="mono">'+esc((m.value||0).toFixed(3))+'</td><td class="t-dim">'+esc(m.detail||"")+'</td></tr>';
            }).join("")+'</tbody></table>');
        }).catch(function(e){ toast("Not loaded", e.message, "crit"); });
      };
      wireSignForm("lesson-"+l.id, {
        prepare:"/api/lessons/"+l.id+"/adopt/prepare",
        submit:"/api/lessons/"+l.id+"/adopt",
        signedOnly:true,
        check:function(){
          if(!runSel.value||!baseSel.value){ toast("Missing runs","select the held-out candidate and baseline runs","med"); return false; }
          return true;
        },
        confirm:"Adopt lesson #"+l.id+" on "+l.surface+"? This bumps the methodology version and is recorded as a signed adoption.",
        body:function(op,kid,att){ return {benchmark_run_id:parseInt(runSel.value,10), baseline_run_id:parseInt(baseSel.value,10), operator:op, key_id:kid, attestation:att}; },
        post:function(b){
          var body={benchmark_run_id:parseInt(runSel.value,10), baseline_run_id:parseInt(baseSel.value,10)};
          if(b.envelope) body.envelope=b.envelope;
          return send("POST","/api/lessons/"+l.id+"/adopt",body);
        },
        done:function(res){ toast("Adopted","lesson #"+res.id+" is v"+res.adopted_version,"info"); router(); }
      });
      $("lessonReject").onclick=function(){
        var why=$("lessonWhy").value.trim(); if(!why){ toast("Missing rationale","say why it is rejected","med"); return; }
        decide("POST","/api/lessons/"+l.id+"/reject",{by:"operator",rationale:why},"Reject");
      };
    }
  }

  function decide(method, path, body, verb){
    send(method, path, body).then(function(){ toast(verb+"ed","recorded","info"); router(); },function(e){ toast(verb+" failed",e.message,"crit"); });
  }
