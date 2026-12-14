  // ---------- Payloads ----------
  function viewPayloads(){
    setCrumb("<b>Payloads</b>"); loading();
    api("/api/payloads?limit=200").then(function(d){
      var items=d.items||[]; window._payloads=items;
      view().innerHTML=panel('Payload archive','<span>'+items.length+'</span>',
        '<table><thead><tr><th>ID</th><th>Status</th><th>Format</th><th>Payload</th><th>Target</th><th>SHA-256</th><th>Eng</th><th>Created</th></tr></thead><tbody>'+
        (items.length?items.map(function(p){ return '<tr class="clk" data-go="/payloads/'+esc(p.id)+'">'+
          '<td class="t-id">#'+esc(p.id)+'</td>'+
          '<td><span class="chip '+esc(p.status)+'">'+esc(p.status)+'</span></td>'+
          '<td class="sev">'+esc(p.format||"")+'</td>'+
          '<td class="t-dim">'+esc(p.payload||"")+'</td>'+
          '<td class="t-dim">'+esc(p.target_asset||"")+'</td>'+
          '<td class="t-faint mono">'+esc(p.artifact_sha256?String(p.artifact_sha256).slice(0,12):"—")+'</td>'+
          '<td class="t-faint">'+(p.engagement_id?'#'+esc(p.engagement_id):'—')+'</td>'+
          '<td class="t-faint">'+esc(fmtDate(p.created_at))+'</td></tr>'; }).join("")
          :'<tr><td colspan="8" class="empty">No payload artifacts yet. Plan or generate one with the <b>generate_payload</b> MCP tool.</td></tr>')+
        '</tbody></table>');
    }).catch(fail);
  }
  function viewPayload(id){
    setCrumb('<a data-go="/payloads">Payloads</a> / <b>#'+esc(id)+'</b>');
    var render=function(p){
      if(!p){ view().innerHTML=panel('Payload #'+esc(id),'','<div class="empty">Payload not found. <a data-go="/payloads">Back to the archive.</a></div>'); return; }
      view().innerHTML=panel('<span class="chip '+esc(p.status)+'">'+esc(p.status)+'</span> payload #'+esc(p.id),'<span>'+esc(p.format||"")+'</span>',
        '<div class="kv">'+
        '<div class="k">Target</div><div class="v">'+esc(p.target_asset||"")+'</div>'+
        '<div class="k">Payload</div><div class="v mono">'+esc(p.payload||"")+'</div>'+
        '<div class="k">Format</div><div class="v">'+esc(p.format||"")+'</div>'+
        (p.engagement_id?'<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(p.engagement_id)+'">#'+esc(p.engagement_id)+'</a></div>':'')+
        (p.artifact_sha256?'<div class="k">SHA-256</div><div class="v mono" style="word-break:break-all">'+esc(p.artifact_sha256)+'</div>':'')+
        (p.artifact_bytes?'<div class="k">Bytes</div><div class="v mono">'+num(p.artifact_bytes)+'</div>':'')+
        (p.policy_decision?'<div class="k">Policy</div><div class="v">'+esc(p.policy_decision)+'</div>':'')+
        (p.operator?'<div class="k">Operator</div><div class="v">'+esc(p.operator)+'</div>':'')+
        '<div class="k">Created</div><div class="v">'+esc(fmtDate(p.created_at))+'</div>'+
        (p.notes?'<div class="k">Notes</div><div class="v" style="white-space:pre-wrap">'+esc(p.notes)+'</div>':'')+
        ((p.options&&Object.keys(p.options).length)?'<div class="k">Options</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(p.options,null,2))+'</pre></div>':'')+
        ((p.deconfliction&&Object.keys(p.deconfliction).length)?'<div class="k">Deconfliction</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(p.deconfliction,null,2))+'</pre></div>':'')+
        '</div>');
    };
    var hit=(window._payloads||[]).filter(function(x){return String(x.id)===String(id);})[0];
    if(hit){ render(hit); return; }
    loading(); api("/api/payloads?limit=500").then(function(d){ window._payloads=d.items||[]; render(window._payloads.filter(function(x){return String(x.id)===String(id);})[0]); }).catch(fail);
  }

