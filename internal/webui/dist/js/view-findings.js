  // ---------- Findings ----------
  // The moves an operator can make, as the triage model allows them. The
  // server decides; anything else it refuses.
  var FINDING_MOVES={
    open:["confirmed","remediated","accepted_risk","false_positive"],
    confirmed:["remediated","accepted_risk","false_positive"],
    remediated:["open"], accepted_risk:["open"], false_positive:["open"]
  };
  function setAside(s){ return s==="accepted_risk"||s==="false_positive"; }
  // signedMove: setting a finding aside, or reopening one, is a sign-off.
  function signedMove(from, to){ return setAside(to)||(setAside(from)&&to==="open"); }
  function dueDay(f){ return f.due_date?String(f.due_date).slice(0,10):""; }
  function overdue(f){ var d=dueDay(f); return !!d && (f.status==="open"||f.status==="confirmed") && d<new Date().toISOString().slice(0,10); }
  // The evidence grade is independent of severity: verified (a record shows
  // it), correlated (facts verified, the link inferred), reported (agent said
  // so) or not established. It is never rendered as brighter than it is.
  var EVIDENCE_GRADE={
    verified:["verified","enabled","a record the report or evidence holds shows it"],
    correlated:["correlated","planned","facts verified; the link is inferred"],
    reported:["reported","","reported by the agent without a direct record"],
    not_established:["not established","deny","asserted, but no evidence establishes it"]
  };
  function evidenceGradeChip(g){
    var m=EVIDENCE_GRADE[g]||EVIDENCE_GRADE.reported;
    return '<span class="chip '+m[1]+'" title="'+esc(m[2])+'">'+esc(m[0])+'</span>';
  }

  // statusHTML shows a finding's status. A fix reads as verified, by a
  // retest, or as claimed, by an operator.
  function statusHTML(f){
    if(f.status!=="remediated") return '<span class="chip '+esc(f.status||"")+'">'+esc(f.status||"")+'</span>';
    return f.fix_verified_at
      ? '<span class="chip enabled" title="a retest verified the fix '+esc(fmtDate(f.fix_verified_at))+'">remediated · verified</span>'
      : '<span class="chip planned" title="an operator says it is fixed; no retest has shown it">remediated · claimed</span>';
  }
  function statusText(f){ return f.status==="remediated"?(f.fix_verified_at?"remediated · verified":"remediated · claimed"):(f.status||""); }

  var HISTORY_KIND={ status_changed:"moved", regression:"regressed", proof_held:"proof held", re_recorded:"recorded again",
    inherited:"carried over", owner_changed:"owner", due_date_changed:"due date" };
  function historyRow(e){
    var what=esc(HISTORY_KIND[e.kind]||e.kind);
    if(e.kind==="owner_changed"||e.kind==="due_date_changed") what+=': '+esc(e.from_value||"—")+' → '+(e.to_value?esc(e.to_value):'<span class="t-dim">cleared</span>');
    else if(e.from_status!==e.to_status) what+=': '+esc(e.from_status)+' → '+esc(e.to_status);
    if(e.source_finding_id) what+=' <a data-go="/findings/'+esc(e.source_finding_id)+'">from #'+esc(e.source_finding_id)+'</a>';
    return '<tr><td class="t-faint">'+esc(fmtDate(e.created_at))+'</td><td>'+what+'</td><td>'+esc(e.actor)+
      (e.signoff_id?' <span class="chip enabled">signed</span>':'')+'</td><td class="t-dim">'+esc(e.note||"")+'</td></tr>';
  }

  function triageHTML(f){
    var moves=f.fix_verified_at?[]:(FINDING_MOVES[f.status]||[]);
    return panel('Triage','<span class="t-dim">every change goes on the history</span>',
      '<div class="form">'+
        (moves.length
          ? '<select class="f" id="tMove"><option value="">move to…</option>'+moves.map(function(s){ return '<option>'+esc(s)+'</option>'; }).join("")+'</select>'
          : '<span class="t-dim">A retest verified the fix. A regression reopens it.</span>')+
        '<input class="f" id="tNote" placeholder="note: why (an accepted risk needs its reason)" style="width:360px"/></div>'+
      '<div class="form" id="tPlain" hidden><input class="f" id="tBy" placeholder="your name" style="width:150px"/><button class="btn go" id="tGo">Move</button></div>'+
      '<div id="tSigned" hidden><div class="hint" style="padding:0 16px">Setting a finding aside, or reopening one, is a sign-off. '+
        'Sign it, or attest by name where signatures are not required.</div>'+signForm("triage-"+f.id, "Sign the move", "attestation (optional)")+'</div>'+
      '<div class="form"><input class="f" id="tOwner" placeholder="owner: who fixes it" value="'+esc(f.owner||"")+'" style="width:200px"/>'+
        '<input class="f" id="tDue" type="date" value="'+esc(dueDay(f))+'"/>'+
        '<input class="f" id="tAssignBy" placeholder="your name" style="width:150px"/>'+
        '<button class="btn" id="tAssign">Save owner and due date</button></div>');
  }

  // A finding's page follows its own changes: a move, an assignment, a proof
  // or a ticket filed re-reads the finding and its history.
  function viewFinding(id){
    var m=current(), url="/api/vulnerabilities/"+id;
    setCrumb('<a data-go="/findings">Findings</a> / <b>#'+esc(id)+'</b>'); loading();
    function load(){
      Promise.all([m.get(url), m.get(url+"/history")]).then(function(r){ render(r[0], r[1].events||[]); }).catch(fail);
    }
    function render(f, hist){
      var ev = (f.evidence && typeof f.evidence === "object") ? f.evidence : {};
      var desc = f.description || ev.description, rem = f.remediation || ev.recommendations;
      var decided=hist.filter(function(e){ return e.kind==="status_changed"||e.kind==="regression"||e.kind==="inherited"; }).pop();
      var carried=decided&&decided.kind==="inherited"&&decided.source_finding_id;
      view().innerHTML=panel('<span class="sev '+esc((f.severity||"").toLowerCase())+'">'+esc((f.severity||"").toUpperCase())+'</span> '+esc(f.title||""), statusHTML(f)+
          (carried?' <span class="chip scope">carried over</span>':''),
        '<div class="kv">'+
        ((ev.target||f.target)?'<div class="k">Target</div><div class="v">'+esc(ev.target||f.target)+'</div>':'')+
        (f.engagement_id?'<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(f.engagement_id)+'">#'+esc(f.engagement_id)+'</a></div>':'')+
        (carried?'<div class="k">Carried over</div><div class="v">set aside on <a data-go="/findings/'+esc(decided.source_finding_id)+'">#'+esc(decided.source_finding_id)+'</a> in an earlier engagement'+
          (decided.signoff_id?' <span class="chip enabled">signed</span>':'')+'</div>':'')+
        '<div class="k">Evidence grade</div><div class="v">'+evidenceGradeChip(f.evidence_grade)+'</div>'+
        '<div class="k">Owner</div><div class="v">'+(f.owner?esc(f.owner):'<span class="t-dim">unassigned</span>')+'</div>'+
        (dueDay(f)?'<div class="k">Due</div><div class="v">'+esc(dueDay(f))+(overdue(f)?' <span class="chip deny">overdue</span>':'')+'</div>':'')+
        (f.accepted_risk_rationale?'<div class="k">Accepted because</div><div class="v">'+esc(f.accepted_risk_rationale)+'</div>':'')+
        (f.attck_technique_id?'<div class="k">ATT&CK</div><div class="v mono">'+esc(f.attck_technique_id)+(f.attck_technique_name?' '+esc(f.attck_technique_name):'')+'</div>':'')+
        (f.cvss_vector?'<div class="k">CVSS</div><div class="v mono">'+esc(f.cvss_vector)+(f.cvss_score?' ('+esc(f.cvss_score)+')':'')+'</div>':'')+
        (f.cwe?'<div class="k">CWE</div><div class="v mono">'+esc(f.cwe)+'</div>':'')+
        '<div class="k">Recorded</div><div class="v">'+esc(fmtDate(f.created_at))+'</div>'+
        (desc?'<div class="k">Description</div><div class="v">'+esc(desc)+'</div>':'')+
        (ev.impact?'<div class="k">Impact</div><div class="v">'+esc(ev.impact)+'</div>':'')+
        (ev.proof?'<div class="k">Proof</div><div class="v mono" style="white-space:pre-wrap">'+esc(ev.proof)+'</div>':'')+
        (rem?'<div class="k">Remediation</div><div class="v">'+esc(rem)+'</div>':'')+
        '</div>')+
        '<div id="fShots"></div>'+
        triageHTML(f)+
        '<div id="fTickets"></div>'+
        panel('History','<span class="t-dim">oldest first</span>', hist.length
          ? '<table><thead><tr><th>When</th><th>Change</th><th>By</th><th>Note</th></tr></thead><tbody id="tHist">'+hist.map(historyRow).join("")+'</tbody></table>'
          : '<div class="empty">No changes yet.</div>');
      wire(f);
      loadFindingShots(f);
      loadFindingTickets(f);
    }
    function move(){ var s=$("tMove"); return s?s.value:""; }
    function note(){ return $("tNote").value.trim(); }
    function changed(what){ toast("Finding #"+id, what, "info"); load(); }
    function patch(body, what){ send("PATCH", url, body).then(function(){ changed(what); }, function(e){ toast("Not changed", e.message, "crit"); }); }
    function wire(f){
      if($("tMove")) $("tMove").onchange=function(){
        var to=move();
        $("tPlain").hidden=!to||signedMove(f.status, to); $("tSigned").hidden=!to||!signedMove(f.status, to);
      };
      $("tGo").onclick=function(){
        var by=$("tBy").value.trim();
        if(!by){ toast("Missing name","who is making this decision","med"); return; }
        patch({ status:move(), note:note(), by:by }, "moved to "+move());
      };
      $("tAssign").onclick=function(){
        var by=$("tAssignBy").value.trim();
        if(!by){ toast("Missing name","who is making this change","med"); return; }
        patch({ owner:$("tOwner").value.trim(), due_date:$("tDue").value, note:note(), by:by }, "owner and due date saved");
      };
      wireSignForm("triage-"+f.id, {
        prepare:url+"/triage/prepare",
        optional:true,
        check:function(){
          if(move()==="accepted_risk"&&!note()){ toast("Missing reason","an accepted risk needs its reason, in the note","med"); return false; }
          return true;
        },
        confirm:function(){ return "Move finding #"+id+" from "+f.status+" to "+move()+"?"; },
        body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att, to:move(), note:note() }; },
        attest:function(by){ return { by:by }; },
        post:function(b){
          var body={ status:move(), note:note() };
          if(b.envelope) body.envelope=b.envelope; else body.by=b.by;
          return send("PATCH", url, body);
        },
        done:function(){ changed("moved to "+move()); }
      });
    }
    var later=null;
    m.on("*",function(ev){
      if(!/^(finding_|exploit_|proof_|ticket_)/.test(ev.type||"") || String((ev.payload||{}).finding_id)!==String(id)) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()) load(); },300);
    });
    load();
  }

  function findingRow(f){
    return '<tr class="clk" data-go="/findings/'+esc(f.id)+'"><td><span class="sev '+esc((f.severity||"").toLowerCase())+'">'+esc(f.severity||"")+'</span></td><td>'+esc(f.title||"")+'</td>'+
      '<td>'+evidenceGradeChip(f.evidence_grade)+'</td><td class="sev t-dim">'+esc(f.attck_technique_id||"—")+'</td><td class="t-dim mono">'+esc(f.cwe||"—")+'</td><td class="t-dim">'+esc(statusText(f))+'</td>'+
      '<td class="t-dim">'+esc(f.owner||"—")+'</td><td class="t-dim">'+(overdue(f)?'<span class="chip deny" title="overdue">'+esc(dueDay(f))+'</span>':esc(dueDay(f)||"—"))+'</td><td class="t-faint">'+esc(fmtDate(f.created_at))+'</td></tr>';
  }

  // The findings table follows the stream: a recorded or re-prioritised
  // finding re-reads the list and only the rows that changed are touched.
  function viewFindings(){
    var m=current();
    setCrumb("<b>Findings</b>");
    view().innerHTML='<div class="toolbar">'+
      '<select id="fSev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>'+
      '<select id="fStatus"><option value="">All statuses</option><option>open</option><option>confirmed</option><option>remediated</option><option>accepted_risk</option><option>false_positive</option></select>'+
      '<input class="f" id="fEng" placeholder="engagement id" style="width:120px"/>'+
      '<input class="f" id="fOwner" placeholder="owner" style="width:140px"/>'+
      '<label class="hint"><input type="checkbox" id="fOverdue"/> overdue</label></div>'+
      panel('Findings','<span id="fCount"></span>',
        '<table><thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th>ATT&CK</th><th>CWE</th><th>Status</th><th>Owner</th><th>Due</th><th>Recorded</th></tr></thead>'+
        '<tbody id="fRows"><tr><td colspan="9" class="empty">Loading…</td></tr></tbody></table>');
    var run=function(){
      var q=[]; var sev=$("fSev").value, stt=$("fStatus").value, eng=$("fEng").value.trim(), own=$("fOwner").value.trim();
      if(sev) q.push("severity="+sev); if(stt) q.push("status="+stt); if(eng) q.push("engagement_id="+encodeURIComponent(eng));
      if(own) q.push("owner="+encodeURIComponent(own)); if($("fOverdue").checked) q.push("overdue=true"); q.push("limit=200");
      m.get("/api/vulnerabilities?"+q.join("&")).then(function(d){
        var items=d.items||[], rows=$("fRows");
        $("fCount").textContent=(d.total||items.length)+" total";
        if(!items.length){ rows.innerHTML='<tr><td colspan="9" class="empty">No findings match these filters.</td></tr>'; return; }
        keyedRows(rows, items, function(f){ return f.id; }, findingRow);
      }).catch(fail);
    };
    var later=null, typed=null;
    m.on("*",function(ev){
      if(!/^(vulnerability_recorded|finding_|exploit_|proof_)/.test(ev.type||"")) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()) run(); },300);
    });
    var debounced=function(){ clearTimeout(typed); typed=setTimeout(run,350); };
    $("fSev").onchange=run; $("fStatus").onchange=run; $("fOverdue").onchange=run; $("fEng").oninput=debounced; $("fOwner").oninput=debounced;
    run();
  }
