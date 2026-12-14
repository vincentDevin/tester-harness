  // ---------- Connections ----------
  // keyCell names the credential behind a session: a client key by its name,
  // or the shared admin token / local stdio, which no key identifies.
  function keyCell(id, name){
    if(!id) return '<span class="t-dim">shared admin token or local stdio</span>';
    return esc(name||"unnamed key")+' <span class="t-faint mono">'+esc(id.slice(0,8))+'</span>';
  }
  function liveKeyCell(c){
    var k=c.client_key||"";
    if(k.indexOf("key:")===0) return keyCell(k.slice(4), c.client_key_name);
    return '<span class="t-dim">'+esc(c.client_key_name||k||"—")+'</span>';
  }
  function viewConnections(){
    setCrumb("<b>Connections</b>"); loading();
    var live='<div id="connLive">'+panel('Live MCP connections','','<div class="empty">Loading…</div>')+'</div>';
    var hist='<div id="connHist">'+panel('Session history','','<div class="empty">Loading…</div>')+'</div>';
    view().innerHTML=live+hist;
    api("/api/mcp-connections").then(function(d){
      var items=d.items||[];
      $("connLive").innerHTML=panel('Live MCP connections','<span>'+items.length+' connected</span>',
        '<table><thead><tr><th>ID</th><th>Client</th><th>Client key</th><th>Transport</th><th>Tool calls</th><th>Connected</th><th>Last activity</th></tr></thead><tbody>'+
        (items.length?items.map(function(c){ return '<tr><td class="t-id">'+esc(String(c.id||"").slice(0,8))+'</td><td>'+esc((c.client_name||"—")+(c.client_version?" "+c.client_version:""))+'</td><td>'+liveKeyCell(c)+'</td><td><span class="chip">'+esc(c.transport||"")+'</span></td><td class="mono">'+num(c.tool_calls)+'</td><td class="t-faint">'+esc(fmtDate(c.connected_at))+'</td><td class="t-faint">'+esc(fmtDate(c.last_activity_at))+'</td></tr>'; }).join(""):'<tr><td colspan="7" class="empty">No client-agents connected right now. Point an MCP client at this harness (with its th_ key) and it appears here.</td></tr>')+
        '</tbody></table>');
    }).catch(function(e){ $("connLive").innerHTML=panel('Live MCP connections','',' <div class="empty">Could not load: '+esc(e&&e.message||e)+'</div>'); });
    Promise.all([
      api("/api/mcp-sessions?limit=100"),
      api("/api/api-keys").catch(function(){ return {items:[]}; })
    ]).then(function(res){
      var items=res[0].items||[], names={};
      (res[1].items||[]).forEach(function(k){ names[k.id]=k.name; });
      $("connHist").innerHTML=panel('Session history','<span>'+items.length+'</span>',
        '<table><thead><tr><th>Client</th><th>Client key</th><th>Transport</th><th>Remote</th><th>Tool calls</th><th>Connected</th><th>Disconnected</th></tr></thead><tbody>'+
        (items.length?items.map(function(s){ var liveS=!s.disconnected_at; return '<tr><td>'+esc((s.client_name||"—")+(s.client_version?" "+s.client_version:""))+'</td><td>'+keyCell(s.api_key_id, names[s.api_key_id])+'</td><td><span class="chip">'+esc(s.transport||"")+'</span></td><td class="t-dim mono">'+esc(s.remote_addr||"—")+'</td><td class="mono">'+num(s.tool_calls)+'</td><td class="t-faint">'+esc(fmtDate(s.connected_at))+'</td><td>'+(liveS?'<span class="chip enabled">live</span>':'<span class="t-faint">'+esc(fmtDate(s.disconnected_at))+'</span>')+'</td></tr>'; }).join(""):'<tr><td colspan="7" class="empty">No past sessions recorded yet.</td></tr>')+
        '</tbody></table>');
    }).catch(function(e){ $("connHist").innerHTML=panel('Session history','','<div class="empty">Could not load: '+esc(e&&e.message||e)+'</div>'); });
  }

