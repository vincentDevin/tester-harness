  // ---------- Operators ----------
  // The people who sign: each operator's enrolled keys with their state, keys
  // enrolled from this browser, and keys enrolled from harness-signoff.
  function keyState(k){
    if(k.compromised_since) return '<span class="chip broken">compromised since '+esc(fmtDate(k.compromised_since))+'</span>';
    if(k.revoked_at) return '<span class="chip failed">revoked</span>'+(k.revoke_reason?' <span class="t-dim">'+esc(k.revoke_reason)+'</span>':'');
    return '<span class="chip enabled">active</span>';
  }
  function operatorPanel(op, held, canSign){
    var on=!op.disabled_at, keys=op.keys||[];
    var rows=keys.length?keys.map(function(k){
      var here=held[k.key_id]?' <span class="chip scope">in this browser</span>':'';
      return '<tr><td class="mono" title="'+esc(k.key_id)+'">'+esc(shortKey(k.key_id))+here+'</td><td>'+esc(k.label||"—")+'</td><td class="t-dim">'+esc(k.alg)+'</td>'+
        '<td class="t-faint">'+esc(fmtDate(k.enrolled_at))+'</td><td>'+keyState(k)+'</td>'+
        '<td>'+(k.revoked_at?'':'<button class="btn danger" data-revoke-key="'+esc(k.key_id)+'" data-op="'+esc(op.id)+'">Revoke</button>')+'</td></tr>';
    }).join(""):'<tr><td colspan="6" class="empty">No keys enrolled. Until one is, this operator\'s sign-offs can only be attested, not signed.</td></tr>';
    var actions=on?'<div class="form">'+
        (canSign?'<input class="f" data-label-for="'+esc(op.id)+'" placeholder="key label, e.g. this laptop" style="width:220px"/>'+
          '<button class="btn go" data-enrol="'+esc(op.id)+'">Enrol a key in this browser</button>':'')+
        '<button class="btn" data-paste-enrol="'+esc(op.id)+'">Paste an enrol request</button>'+
        '<button class="btn danger" data-disable-op="'+esc(op.id)+'">Disable</button></div>'+
        '<div class="form" data-paste-box="'+esc(op.id)+'" hidden><textarea class="f mono" rows="5" style="width:100%" placeholder="output of: harness-signoff enrol-proof --key … --operator '+esc(op.handle)+'"></textarea>'+
        '<button class="btn go" data-paste-submit="'+esc(op.id)+'">Enrol</button></div>':'';
    return '<div>'+panel(esc(op.handle)+(op.display_name?' <span class="t-dim">'+esc(op.display_name)+'</span>':''),
      on?'<span class="chip enabled">enabled</span>':'<span class="chip failed">disabled '+esc(fmtDate(op.disabled_at))+'</span>',
      '<table><thead><tr><th>Key</th><th>Label</th><th>Alg</th><th>Enrolled</th><th>State</th><th></th></tr></thead><tbody>'+rows+'</tbody></table>'+actions)+'</div>';
  }

  function viewOperators(){
    var m=current();
    setCrumb("<b>Operators</b>");
    view().innerHTML=
      panel('Add operator','<span class="meta">a person who signs sign-offs with an enrolled key</span>',
        '<div class="form"><input class="f" id="opHandle" placeholder="handle" style="width:150px"/>'+
        '<input class="f" id="opName" placeholder="display name (optional)" style="width:220px"/>'+
        '<button class="btn go" id="opCreate">Add</button></div>')+
      '<div class="hint" id="opSigning"></div>'+
      '<div id="opList"><div class="panel"><div class="empty">Loading…</div></div></div>';
    var ops=[];
    function load(){
      Promise.all([m.get("/api/operators"), browserKeys().catch(function(){ return []; }), ed25519Ready()]).then(function(r){
        // The key store answers on its own time: the view may be gone by then.
        if(!m.alive()) return;
        ops=r[0].items||[];
        var held={}; r[1].forEach(function(k){ held[k.key_id]=k; });
        $("opSigning").textContent = r[2]
          ? "Keys enrolled here are made by this browser and cannot be exported. Use harness-signoff to keep a key off the browser."
          : !window.isSecureContext
            ? "Browser keys need the console on https (or on localhost); this page is plain http. Enrol a key from harness-signoff and paste its enrol request."
            : "This browser cannot make Ed25519 keys. Enrol a key from harness-signoff and paste its enrol request.";
        if(!ops.length){ $("opList").innerHTML=panel('Operators','','<div class="empty">No operators yet. Add one above, then enrol a key for them.</div>'); return; }
        keyedRows($("opList"), ops, function(op){ return op.id; }, function(op){ return operatorPanel(op, held, r[2]); });
      }).catch(fail);
    }
    function byID(id){ return ops.filter(function(o){ return String(o.id)===String(id); })[0]; }
    function done(title){ return function(){ toast(title,"","info"); load(); }; }
    function failed(title){ return function(err){ toast(title, err.message||String(err), "crit"); }; }

    $("opCreate").onclick=function(){
      var handle=$("opHandle").value.trim();
      if(!handle){ toast("Missing handle","","med"); return; }
      send("POST","/api/operators",{ handle:handle, display_name:$("opName").value.trim() })
        .then(function(){ $("opHandle").value=""; $("opName").value=""; load(); }, failed("Add failed"));
    };
    $("opList").addEventListener("click", function(e){
      var el=e.target.closest&&e.target.closest("button"); if(!el) return;
      var op;
      if((op=byID(el.getAttribute("data-enrol")))){
        var label=(document.querySelector('[data-label-for="'+op.id+'"]')||{}).value||"";
        el.disabled=true;
        enrolBrowserKey(op, label.trim()).then(done("Key enrolled in this browser"), failed("Enrol failed")).then(function(){ el.disabled=false; });
      } else if((op=byID(el.getAttribute("data-paste-enrol")))){
        var box=document.querySelector('[data-paste-box="'+op.id+'"]'); box.hidden=!box.hidden;
      } else if((op=byID(el.getAttribute("data-paste-submit")))){
        var req; try{ req=JSON.parse(document.querySelector('[data-paste-box="'+op.id+'"] textarea').value); }catch(err){ toast("Not JSON","paste the whole output of harness-signoff enrol-proof","med"); return; }
        send("POST","/api/operators/"+encodeURIComponent(op.id)+"/keys",req).then(done("Key enrolled"), failed("Enrol failed"));
      } else if((op=byID(el.getAttribute("data-op"))) && el.hasAttribute("data-revoke-key")){
        var reason=prompt("Why is this key being revoked?"); if(reason===null) return;
        var since=prompt("If the key was compromised, since when? (RFC 3339 time; leave blank if it was not)","");
        if(since===null) return;
        send("POST","/api/operators/"+encodeURIComponent(op.id)+"/keys/"+encodeURIComponent(el.getAttribute("data-revoke-key"))+"/revoke",
          { reason:reason, compromised_since:since.trim() }).then(done("Key revoked"), failed("Revoke failed"));
      } else if((op=byID(el.getAttribute("data-disable-op")))){
        if(!confirm("Disable "+op.handle+"? They can no longer sign; what they signed stays valid.")) return;
        send("POST","/api/operators/"+encodeURIComponent(op.id)+"/disable",{}).then(done("Operator disabled"), failed("Disable failed"));
      }
    });
    var later=null;
    m.on("*", function(ev){
      if(!/^operator_/.test(ev.type||"")) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()) load(); }, 300);
    });
    load();
  }
