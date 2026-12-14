  // ---------- CVE matches ----------
  // loadEngCVEs is the engagement's CVE triage queue: the CVEs that may
  // touch its discovered services, strongest and known exploited first,
  // each to promote to a finding or set aside. Advisory text is shown as text.
  var CVE_CONFIDENCE={version_in_range:["deny","version in range"], product_only:["partial","product only"], version_out_of_range:["","out of range"]};
  function loadEngCVEs(id){
    api("/api/engagements/"+id+"/cve-matches").then(function(r){
      var el=$("engCVEs"); if(!el) return;
      var items=r.items||[];
      el.innerHTML=panel('CVE matches','<span>'+items.length+'</span> <input id="cveBy" placeholder="your name" style="width:130px">',
        '<div class="t-dim" style="padding:10px 16px; border-bottom:1px solid var(--line-soft)">'+esc(r.note||"")+' A match is information: nothing is sent to a target.</div>'+
        '<table><thead><tr><th>CVE</th><th>Confidence</th><th>Service</th><th>Why</th><th>Status</th><th></th></tr></thead><tbody>'+
        (items.length?items.map(cveRow).join(""):'<tr><td colspan="6" class="empty">No CVE matches. CVE data is imported by the operator (POST /api/cve/import), or asserted by an agent.</td></tr>')+
        '</tbody></table>');
      el.querySelectorAll("[data-cve-triage]").forEach(function(b){ b.onclick=function(){ triageCVE(id, b); }; });
    }).catch(function(){});
  }
  function cveRow(m){
    var c=CVE_CONFIDENCE[m.confidence]||["",m.confidence], basis=m.basis||{};
    var intel=(m.kev?' <span class="chip deny" title="listed as known exploited">KEV</span>':'')+
      (m.epss!=null?' <span class="t-faint" style="white-space:nowrap" title="EPSS score">EPSS '+esc((m.epss*100).toFixed(1))+'%</span>':'');
    var status=m.status==="promoted"&&m.finding_id?'<a data-go="/findings/'+esc(m.finding_id)+'">promoted</a>':esc(m.status);
    if(m.decided_by) status+='<div class="t-faint">'+esc(m.decided_by)+(m.decision_note?': '+esc(m.decision_note):'')+'</div>';
    var actions=m.status==="open"?'<button class="btn" data-cve-triage="promote" data-match="'+esc(m.id)+'">Promote</button> '+
      '<button class="btn" data-cve-triage="dismiss" data-match="'+esc(m.id)+'">Dismiss</button>':'';
    return '<tr><td><span class="mono">'+esc(m.cve_id)+'</span>'+intel+(m.summary?'<div class="t-faint">'+esc(m.summary)+'</div>':'')+'</td>'+
      '<td><span class="chip '+esc(c[0])+'">'+esc(c[1])+'</span></td>'+
      '<td class="mono">'+esc(m.address)+':'+esc(m.port)+'/'+esc(m.proto)+'<div class="t-dim">'+esc((m.product||"")+" "+(m.product_version||""))+'</div></td>'+
      '<td class="t-dim">'+esc(basis.reason||"")+'<div class="t-faint">'+esc(basis.source||"")+' '+esc(basis.constraint||"")+'</div></td>'+
      '<td>'+status+'</td><td>'+actions+'</td></tr>';
  }
  function triageCVE(id, btn){
    var by=($("cveBy")||{value:""}).value.trim();
    if(!by){ toast("Missing name","who is making this decision","med"); return; }
    var to=btn.getAttribute("data-cve-triage"), match=btn.getAttribute("data-match"), body={by:by};
    if(to==="dismiss"){ var note=window.prompt("Why set this match aside? (kept with it)"); if(note===null) return; body.note=note; }
    btn.disabled=true;
    send("POST", "/api/engagements/"+encodeURIComponent(id)+"/cve-matches/"+encodeURIComponent(match)+"/"+to, body).then(function(m){
      toast(m.cve_id, to==="promote"?"promoted to a finding":"set aside", "info");
      loadEngCVEs(id);
    }, function(err){ btn.disabled=false; toast("Not changed", err.message||String(err), "crit"); });
  }
