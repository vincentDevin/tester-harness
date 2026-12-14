  // ---------- Coverage (ATT&CK matrix) ----------
  function viewCoverage(id){
    setCrumb("<b>Coverage</b>");
    if(!id){
      view().innerHTML='<div class="toolbar">Engagement <select id="covEng"><option value="">select…</option></select></div>'+panel('ATT&CK coverage','','<div class="empty">Pick an engagement to see its ATT&CK coverage matrix — which techniques were attempted and whether your sensors detected them.</div>');
      api("/api/engagements?limit=100").then(function(d){ (d.items||[]).forEach(function(e){ var o=document.createElement("option"); o.value=e.id; o.textContent="#"+e.id+" "+(e.name||""); $("covEng").appendChild(o); }); }).catch(function(){});
      $("covEng").onchange=function(){ if(this.value) go("/coverage/"+this.value); };
      return;
    }
    setCrumb('<a data-go="/coverage">Coverage</a> / <b>#'+esc(id)+'</b>'); loading();
    api("/api/engagements/"+id+"/coverage").then(function(g){
      var cells=g.cells||[], tactics=g.tactics||[], s=g.summary||{};
      var byTactic={}; cells.forEach(function(c){ (byTactic[c.tactic]=byTactic[c.tactic]||[]).push(c); });
      var cols = (tactics.length?tactics:Object.keys(byTactic).map(function(t){return {shortname:t,name:t};})).filter(function(t){ return (byTactic[t.shortname]||[]).length>0; }).map(function(t){
        var list=byTactic[t.shortname]||[];
        return '<div class="tcol"><h4>'+esc(t.name||t.shortname)+'<span>'+list.length+'</span></h4>'+ list.map(function(c){ return '<div class="cell '+esc(c.state)+'" data-tech="'+esc(c.attck_technique_id)+'" title="'+esc((c.technique_name||"")+' ('+c.state+')'+((c.kinds||[]).length?' · exercised by '+c.kinds.join(", "):''))+'">'+esc(c.attck_technique_id)+kindBadge(c.kinds)+'</div>'; }).join("")+'</div>';
      }).join("");
      var det=int(s.detected), missed=int(s.missed), part=int(s.partial), size=int(s.campaign_size)||cells.length;
      var other=Math.max(0,size-det-missed-part);
      var ratio = size? '<div class="ratio">'+
        bar(det,size,"var(--ok)")+bar(part,size,"var(--warn)")+bar(missed,size,"var(--danger)")+bar(other,size,"var(--surface-3)")+'</div>' : '';
      view().innerHTML=panel('ATT&CK coverage — engagement #'+esc(id),'<span>'+size+' techniques</span>',
        '<div class="cov-top">'+
          covStat(size,"In campaign","")+covStat(det,"Detected","var(--ok)")+covStat(part,"Partial","var(--warn)")+covStat(missed,"Missed","var(--danger)")+
        '</div>'+ratio+
        '<div class="legend"><span><i class="sw" style="background:var(--ok)"></i>detected</span><span><i class="sw" style="background:var(--warn)"></i>partial</span><span><i class="sw" style="background:var(--danger)"></i>missed</span><span><i class="sw" style="background:var(--surface-3)"></i>not attempted</span></div>'+
        (cells.length?'<div class="matrix" id="covMatrix">'+cols+'</div>':'<div class="empty">No techniques in this engagement\'s campaign yet. Record attempts or findings tagged with ATT&CK techniques and they appear here.</div>'))+
        '<div id="covDetail"></div>';
      var m=$("covMatrix");
      if(m) m.onclick=function(ev){ var el=ev.target.closest("[data-tech]"); if(el) covDetail(id, cells.filter(function(c){ return c.attck_technique_id===el.getAttribute("data-tech"); })[0]); };
    }).catch(fail);
  }
  // kindBadge marks what exercised a cell: E exploit attempt, B beacon test, T tool run.
  function kindBadge(kinds){
    var k=(kinds||[]).map(function(x){ return {exploit_attempt:"E",beacon_test:"B",tool_run:"T"}[x]||""; }).join("");
    return k?'<span class="kinds">'+esc(k)+'</span>':'';
  }
  // covDetail lists what exercised one technique and each verdict's basis and rule.
  function covDetail(id, cell){
    if(!cell) return;
    var ids={}; (cell.observation_ids||[]).forEach(function(o){ ids[o]=1; });
    api("/api/engagements/"+id+"/observations").then(function(d){
      var obs=(d.items||[]).filter(function(o){ return ids[o.id]; });
      $("covDetail").innerHTML=panel(esc(cell.attck_technique_id)+' '+esc(cell.technique_name||""),'<span class="chip '+esc(cell.state)+'">'+esc(cell.state)+'</span> <a class="chip" data-go="/detection/'+esc(id)+'/adjudication">Adjudicate</a>',
        '<table><thead><tr><th>Observation</th><th>Kind</th><th>Asset</th><th>Verdict</th><th>Basis</th><th>Rule that fired</th></tr></thead><tbody>'+
        (obs.length?obs.map(function(o){
          var vs=o.verdicts.length?o.verdicts:[{}];
          return vs.map(function(r){ return '<tr><td class="t-id">#'+esc(o.id)+'</td><td>'+esc(o.kind)+'</td><td class="t-dim">'+esc(o.asset||"—")+'</td><td>'+(r.verdict?'<span class="chip '+esc(r.verdict)+'">'+esc(r.source)+': '+esc(r.verdict)+'</span>':'<span class="t-faint">pending</span>')+'</td><td>'+esc(r.match_basis||"—")+'</td><td>'+esc(r.rule_name||r.rule_id||r.alert_ref||"—")+'</td></tr>'; }).join("");
        }).join(""):'<tr><td colspan="6" class="empty">Nothing exercised this technique yet.</td></tr>')+'</tbody></table>');
    }).catch(function(e){ $("covDetail").innerHTML=panel('Observations','','<div class="empty">'+esc(e.message)+'</div>'); });
  }
  function bar(v,total,color){ var pct=total?(100*v/total):0; return pct>0?'<i style="width:'+pct.toFixed(1)+'%;background:'+color+'"></i>':''; }
  function covStat(v,label,color){ return '<div class="stat"><div class="k">'+esc(label)+'</div><div class="v"'+(color?' style="color:'+color+'"':'')+'>'+v+'</div></div>'; }

