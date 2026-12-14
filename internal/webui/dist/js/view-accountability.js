  // ---------- Accountability ----------
  // The floor is fixed at build time: this page reads it and says so. Nothing
  // here can switch a component off, and there is no write to try.
  function floorRow(c){
    return '<tr><td class="mono">'+esc(c.id||"")+'</td><td><b>'+esc(c.name||"")+'</b><div class="t-dim" style="font-size:12px">'+esc(c.description||"")+'</div></td>'+
      '<td>'+(c.enforced?'<span class="chip enabled">enforced</span>':'<span class="chip deny">not enforced</span>')+'</td>'+
      '<td>'+(c.configurable?'<span class="chip broken">configurable</span>':'<span class="chip">fixed</span>')+'</td>'+
      '<td class="t-faint mono" style="font-size:11px; word-break:break-all">'+esc(c.code||"—")+'<div>'+esc(c.tests||"")+'</div></td></tr>';
  }
  function viewAccountability(){
    setCrumb("<b>Accountability</b>"); loading();
    Promise.all([
      api("/api/accountability/floor").catch(function(e){ return {error:e.message}; }),
      api("/api/engagements?limit=100").catch(function(){ return {items:[]}; })
    ]).then(function(r){
      var f=r[0]||{}, comps=f.components||[], engs=r[1].items||[];
      var state=f.immutable?'<span class="chip enabled">immutable</span>':(f.error?'<span class="chip failed">unavailable</span>':'<span class="chip deny">not reported</span>');
      var engRows=engs.map(function(e){
        return '<tr class="clk" data-go="/engagements/'+esc(e.id)+'"><td class="t-id">#'+esc(e.id)+'</td><td>'+esc(e.name||"")+'</td>'+
          '<td><span class="chip '+esc(e.status||"")+'">'+esc(e.status||"")+'</span></td>'+
          '<td class="t-faint">open the engagement for its vantages, created-artifact ledger and captured-secret inventory</td></tr>';
      }).join("");
      view().innerHTML=
        panel('Immutable accountability floor', state,
          '<div class="hint" style="padding:10px 16px">Every engagement runs under these properties. Each is enforced in code with no configuration path that turns it off; this read is the only route, and there is no write.</div>'+
          '<table><thead><tr><th>ID</th><th>Property</th><th>State</th><th>Configuration</th><th>Code and tests</th></tr></thead><tbody>'+
          (comps.length?comps.map(floorRow).join(""):'<tr><td colspan="5" class="empty">The floor report is unavailable: '+esc(f.error||"no components reported")+'</td></tr>')+'</tbody></table>')+
        panel('Overtness and engagement surfaces','<span>'+engs.length+' engagement(s)</span>',
          '<div class="hint" style="padding:10px 16px">Target-facing overtness (stealth, deconflicted or loud, and the covert clause) is edited on each engagement\'s Rules of Engagement draft. '+
          'The engagement page also shows its vantages with their fingerprint, pacing and egress chain, its created-artifact ledger, its captured-secret inventory (metadata only) and the evidence grade on every finding.</div>'+
          '<table><thead><tr><th>ID</th><th>Name</th><th>Status</th><th>Surfaces</th></tr></thead><tbody>'+
          (engRows||'<tr><td colspan="4" class="empty">No engagements yet. Start one with the <b>start_engagement</b> MCP tool.</td></tr>')+'</tbody></table>');
    }).catch(fail);
  }
