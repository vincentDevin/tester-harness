  // ---------- Engagement surfaces: vantages, artifacts, captured secrets ----------
  // Each reads metadata only. A captured value never reaches the browser; the
  // digest identifies it for reuse checks, and the approval inbox decides a
  // cross-vantage reuse.
  function loadEngVantages(id){
    var el=$("engVantages"); if(!el) return;
    el.innerHTML=panel('Vantages','<span class="t-dim">loading…</span>','<div class="empty">Loading…</div>');
    api("/api/engagements/"+id+"/vantages").then(function(d){
      var items=d.items||[];
      var rows=items.map(function(v){
        var p=v.profile||{};
        var cap=(v.captured||[]).map(function(a){
          return '<tr><td class="mono">'+esc(a.kind||"")+'</td><td>'+esc(a.label||"—")+'</td>'+
            '<td class="mono t-faint" title="SHA-256 of the captured value; the value itself is never stored">'+esc(String(a.digest||"").slice(0,12))+'</td>'+
            '<td class="t-dim">'+esc(a.source||"—")+'</td><td class="mono">'+esc(a.use_count||0)+'</td>'+
            '<td class="t-faint">'+esc(a.last_used_at?fmtDate(a.last_used_at):"—")+'</td></tr>';
        }).join("");
        return '<tr><td class="t-id mono">'+esc(v.vantage)+'</td>'+
          '<td class="mono t-dim" style="font-size:11px; word-break:break-all">'+esc(p.user_agent||"—")+'</td>'+
          '<td class="t-dim" style="font-size:11px">'+esc((p.header_order||[]).join(", "))+'<div class="t-faint">'+esc(p.header_casing||"")+'</div></td>'+
          '<td class="mono t-dim">'+esc(p.tls_profile||"—")+' / '+esc(p.h2_profile||"—")+'</td>'+
          '<td class="t-dim">'+esc(p.pacing_distribution||"—")+(p.pacing_scale?' <span class="t-faint">×'+esc(p.pacing_scale)+'</span>':'')+'</td>'+
          '<td class="mono t-dim" style="font-size:11px">'+esc(v.egress_chain||"direct")+'</td>'+
          '<td><span class="chip">'+esc(v.credentials||0)+' cred</span> <span class="chip">'+esc(v.sessions||0)+' sess</span> <span class="chip">'+esc(v.capability_urls||0)+' url</span></td>'+
          '<td class="t-faint">'+esc(v.last_used_at?fmtDate(v.last_used_at):"—")+'</td></tr>'+
          '<tr><td colspan="8" style="padding:0 16px 10px"><table><thead><tr><th>Captured</th><th>Label</th><th>Digest</th><th>Source</th><th>Uses</th><th>Last used</th></tr></thead><tbody>'+
          (cap||'<tr><td colspan="6" class="empty">Nothing captured from this vantage.</td></tr>')+'</tbody></table></td></tr>';
      }).join("");
      el.innerHTML=panel('Vantages','<span>'+items.length+'</span>',
        '<div class="hint" style="padding:10px 16px">Each vantage has its own User-Agent, header order/casing, TLS and HTTP/2 fingerprint and pacing. '+
        'A captured credential or session stays bound to the vantage it came from; replaying it from another needs an operator approval in the <a data-go="/inbox">approvals inbox</a>.</div>'+
        '<table><thead><tr><th>Vantage</th><th>User-Agent</th><th>Header order / casing</th><th>TLS / HTTP-2</th><th>Pacing</th><th>Egress</th><th>Bound</th><th>Last used</th></tr></thead><tbody>'+
        (rows||'<tr><td colspan="8" class="empty">No vantages configured.</td></tr>')+'</tbody></table>');
    }).catch(function(e){ if($("engVantages")) $("engVantages").innerHTML=panel('Vantages','','<div class="empty">'+esc(e.message)+'</div>'); });
  }

  function loadEngArtifacts(id){
    var el=$("engArtifacts"); if(!el) return;
    api("/api/engagements/"+id+"/created-artifacts").then(function(d){
      var items=d.items||[];
      var rows=items.map(function(a){
        var done=a.status==="torn_down";
        return '<tr><td class="mono">'+esc(a.kind||"")+'</td><td>'+esc(a.label||"")+'</td><td class="t-dim mono">'+esc(a.box||"")+'</td>'+
          '<td>'+(done?'<span class="chip enabled">torn down</span>':'<span class="chip deny">outstanding</span>')+'</td>'+
          '<td class="t-faint" style="font-size:11px">'+esc(a.teardown||"")+(a.verify?' · verify: '+esc(a.verify):'')+'</td>'+
          '<td class="t-faint">'+esc(fmtDate(a.created_at))+(a.torn_down_at?'<div>'+esc(fmtDate(a.torn_down_at))+'</div>':'')+'</td>'+
          '<td class="t-dim">'+esc(a.note||"")+'</td></tr>';
      }).join("");
      el.innerHTML=panel('Created artifacts','<span>'+(items.filter(function(a){return a.status!=="torn_down";}).length)+' outstanding</span>',
        '<div class="hint" style="padding:10px 16px">Every artifact the engagement creates is recorded with how to remove and verify it. '+
        'Finishing or aborting the engagement runs teardown and marks each entry torn down only when verification shows it absent.</div>'+
        '<table><thead><tr><th>Kind</th><th>Label</th><th>Box</th><th>Teardown state</th><th>Removal</th><th>Created</th><th>Note</th></tr></thead><tbody>'+
        (rows||'<tr><td colspan="7" class="empty">No created artifacts recorded.</td></tr>')+'</tbody></table>');
    }).catch(function(e){ if($("engArtifacts")) $("engArtifacts").innerHTML=panel('Created artifacts','','<div class="empty">'+esc(e.message)+'</div>'); });
  }

  function loadEngSecrets(id){
    var el=$("engSecrets"); if(!el) return;
    api("/api/engagements/"+id+"/captured-secrets").then(function(d){
      var items=d.items||[];
      var rows=items.map(function(s){
        var live=s.status!=="destroyed";
        return '<tr><td class="mono">'+esc(s.kind||"")+'</td><td>'+esc(s.label||"")+'</td><td class="t-dim">'+esc(s.source||"")+'</td>'+
          '<td>'+(live?'<span class="chip">active</span>':'<span class="chip enabled">destroyed</span>')+'</td>'+
          '<td class="mono">'+esc(s.use_count||0)+'</td><td class="t-faint">'+esc(s.last_used_at?fmtDate(s.last_used_at):"—")+'</td>'+
          '<td class="t-faint">'+esc(fmtDate(s.created_at))+(s.destroyed_at?'<div>'+esc(fmtDate(s.destroyed_at))+'</div>':'')+'</td>'+
          '<td class="t-dim">'+esc(s.note||"")+'</td></tr>';
      }).join("");
      el.innerHTML=panel('Captured secrets','<span>'+items.length+' metadata-only</span>',
        '<div class="hint" style="padding:10px 16px">Only metadata is shown; a captured value is encrypted at rest and never returned by any read. '+
        'Using one needs a signed Rules of Engagement and an operator approval, and close-out destroys every active secret.</div>'+
        '<table><thead><tr><th>Kind</th><th>Label</th><th>Source</th><th>Status</th><th>Uses</th><th>Last used</th><th>Created</th><th>Note</th></tr></thead><tbody>'+
        (rows||'<tr><td colspan="8" class="empty">No captured secrets.</td></tr>')+'</tbody></table>');
    }).catch(function(e){ if($("engSecrets")) $("engSecrets").innerHTML=panel('Captured secrets','','<div class="empty">'+esc(e.message)+'</div>'); });
  }
