  // ---------- priority review ----------
  // The engagement's open findings by their stored priority decision: Act,
  // Attend or Track, each with the inputs it was read from, the rule that
  // matched and the policy. A finding decided below its severity says so,
  // and its rationale shows why. Filter and sort are local to the panel;
  // a priority or triage change reloads it.
  var PRIORITY_RANK={act:3, attend:2, track:1};
  var SEVERITY_RANK={CRITICAL:4, HIGH:3, MEDIUM:2, LOW:1, INFO:0};
  var priorityView={};

  function loadEngPriority(id){
    var el=$("engPriority"); if(!el) return;
    api("/api/engagements/"+id+"/priority").then(function(q){
      priorityView[id]=priorityView[id]||{ filter:"all", sort:"priority" };
      drawPriority(id, q);
    }).catch(function(e){
      var msg=String(e&&e.message||e)==="http 503"?"The priority queue is unavailable here (it needs Postgres).":"Could not load: "+(e&&e.message||e);
      el.innerHTML=panel('Priority','','<div class="empty">'+esc(msg)+'</div>');
    });
  }

  // belowSeverity reports a decision lower than the finding's severity reads.
  function belowSeverity(f){
    var sev=SEVERITY_RANK[String(f.severity||"").toUpperCase()]||0;
    return (sev>=3&&f.outcome==="track")||(sev===4&&f.outcome==="attend");
  }

  function drawPriority(id, q){
    var el=$("engPriority"); if(!el) return;
    var v=priorityView[id], c=q.counts||{};
    var rows=(q.findings||[]).slice();
    if(v.filter==="undecided") rows=(q.unprioritized||[]).slice();
    else if(v.filter!=="all") rows=rows.filter(function(f){ return f.outcome===v.filter; });
    if(v.sort==="severity"){
      rows.sort(function(a,b){
        return (SEVERITY_RANK[String(b.severity||"").toUpperCase()]||0)-(SEVERITY_RANK[String(a.severity||"").toUpperCase()]||0) ||
          (PRIORITY_RANK[b.outcome]||0)-(PRIORITY_RANK[a.outcome]||0);
      });
    }
    function opt(val, label, cur){ return '<option value="'+esc(val)+'"'+(val===cur?' selected':'')+'>'+esc(label)+'</option>'; }
    var meta='<span>'+esc((c.act||0)+' act · '+(c.attend||0)+' attend · '+(c.track||0)+' track')+'</span> '+
      '<select class="f" id="prFilter">'+opt("all","every decided finding",v.filter)+opt("act","Act",v.filter)+opt("attend","Attend",v.filter)+
        opt("track","Track",v.filter)+opt("undecided","not decided yet",v.filter)+'</select> '+
      '<select class="f" id="prSort">'+opt("priority","by priority",v.sort)+opt("severity","by severity",v.sort)+'</select>';
    var note=(q.unprioritized||[]).length||q.closed?'<div class="t-dim" style="padding:10px 16px; border-bottom:1px solid var(--line-soft)">'+
      esc(((q.unprioritized||[]).length?(q.unprioritized.length+" not decided yet"):"")+((q.unprioritized||[]).length&&q.closed?" · ":"")+
        (q.closed?(q.closed+" fixed or set aside, not ranked"):""))+'</div>':'';
    var body=rows.length?'<table><thead><tr><th>Priority</th><th>Severity</th><th>Finding</th><th>Status</th><th>Why</th></tr></thead><tbody>'+
      rows.map(priorityRow).join("")+'</tbody></table>':
      '<div class="empty">'+(v.filter==="all"?"No finding has a priority decision yet. The harness decides one as each finding is recorded and as its signals change.":"No finding here.")+'</div>';
    el.innerHTML=panel('Priority', meta, note+body);
    $("prFilter").onchange=function(){ v.filter=this.value; drawPriority(id, q); };
    $("prSort").onchange=function(){ v.sort=this.value; drawPriority(id, q); };
  }

  function priorityRow(f){
    var sev=String(f.severity||"").toLowerCase(), out=f.outcome||"";
    var status=esc(f.status||"")+(f.fix_verified?' <span class="chip enabled">fix verified</span>':'')+
      (f.owner?'<div class="t-faint">'+esc(f.owner)+(f.due_date?' · due '+esc(f.due_date):'')+'</div>':'');
    var why=out?'<div class="t-dim">'+esc(f.rationale||"")+'</div>'+
        '<div class="t-faint mono" style="font-size:11px">rule '+esc(f.matched_rule||"")+' · '+esc(f.policy_version||"")+' · '+esc(fmtDate(f.computed_at))+'</div>':
      '<span class="t-faint">not decided yet</span>';
    return '<tr data-priority-row="'+esc(f.finding_id)+'"><td>'+(out?'<span class="chip prio-'+esc(out)+'">'+esc(out)+'</span>':'—')+
      (out&&belowSeverity(f)?' <span class="chip planned" title="decided below what its severity reads">below its severity</span>':'')+'</td>'+
      '<td><span class="sev '+esc(sev)+'">'+esc(f.severity||"")+'</span></td>'+
      '<td><a data-go="/findings/'+esc(f.finding_id)+'">#'+esc(f.finding_id)+' '+esc(f.title||"")+'</a></td>'+
      '<td>'+status+'</td><td>'+why+'</td></tr>';
  }
