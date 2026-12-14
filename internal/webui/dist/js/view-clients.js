  // ---------- Clients (per-agent API keys) ----------
  function viewClients(){
    setCrumb("<b>Clients</b>");
    view().innerHTML=
      panel('Issue a client-agent key','<span class="meta">each client-agent connects to <span class="chip">/mcp</span> with its own key</span>',
        '<div class="form">'+
          '<input class="f" id="ckName" placeholder="client name — e.g. recon-bot" style="width:220px"/>'+
          '<input class="f" id="ckRole" placeholder="role (optional — scopes its tools)" style="width:230px"/>'+
          '<input class="f" id="ckTTL" type="number" min="0" placeholder="TTL hours (0 = never)" style="width:170px"/>'+
          '<button class="btn go" id="ckCreate">Mint key</button>'+
        '</div>'+
        '<div id="ckReveal"></div>')+
      '<div id="ckTable">'+panel('Client keys','','<div class="empty">Loading…</div>')+'</div>';
    $("ckCreate").onclick=function(){
      var name=$("ckName").value.trim(); if(!name){ $("ckName").focus(); return; }
      var body={ name:name, role:$("ckRole").value.trim(), ttl_hours:int($("ckTTL").value) };
      $("ckCreate").disabled=true;
      send("POST","/api/api-keys",body).then(function(k){
        $("ckReveal").innerHTML='<div class="reveal"><div class="lbl">New key for <b>'+esc(k.name)+'</b>'+(k.role?' · role '+esc(k.role):'')+' — copy it now, it will not be shown again</div><code>'+esc(k.key||"")+'</code><div class="warn">Give this to the client-agent as its MCP bearer token.</div></div>';
        $("ckName").value=""; $("ckRole").value=""; $("ckTTL").value="";
        loadKeys();
      }).catch(function(e){ toast("Mint failed", e.message||String(e), "crit"); }).then(function(){ $("ckCreate").disabled=false; });
    };
    function loadKeys(){
      api("/api/api-keys").then(function(d){
        var items=d.items||[];
        $("ckTable").innerHTML=panel('Client keys','<span>'+items.length+'</span>',
          '<table><thead><tr><th>Name</th><th>Prefix</th><th>Role</th><th>Created</th><th>Last used</th><th>Status</th><th></th></tr></thead><tbody>'+
          (items.length?items.map(function(k){
            var revoked=!!k.revoked_at, expired=k.expires_at&&(new Date(k.expires_at)<new Date());
            var st=revoked?'<span class="chip failed">revoked</span>':(expired?'<span class="chip">expired</span>':'<span class="chip enabled">active</span>');
            return '<tr><td>'+esc(k.name||"")+'</td><td class="mono t-dim">'+esc(k.key_prefix||"")+'…</td><td class="t-dim">'+esc(k.role||"—")+'</td><td class="t-faint">'+esc(fmtDate(k.created_at))+'</td><td class="t-faint">'+esc(k.last_used_at?fmtDate(k.last_used_at):"never")+'</td><td>'+st+'</td><td>'+(revoked?'':'<button class="btn danger" data-revoke="'+esc(k.id)+'">Revoke</button>')+'</td></tr>';
          }).join(""):'<tr><td colspan="7" class="empty">No client keys yet. Mint one above and hand it to a client-agent.</td></tr>')+
          '</tbody></table>');
      }).catch(fail);
    }
    loadKeys();
  }

