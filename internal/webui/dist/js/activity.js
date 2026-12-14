  // ---------- live activity (shared buffer) ----------
  var activity = [];
  var localSeq = 0;
  function evKey(ev){ return ev.id||(ev._k=ev._k||"l"+(++localSeq)); }
  function pushEvent(ev){
    // Security-relevant events also feed the dedicated security view + a toast,
    // so operators notice them without watching the raw activity stream.
    if(ev.type && Object.prototype.hasOwnProperty.call(SEC_SEV, ev.type)){
      var fresh = !ev.id || !secEvents.some(function(e){ return e.id===ev.id; });
      pushSec(ev);
      if(fresh) toast(secTitle(ev.type), secLabel(ev), SEC_SEV[ev.type]);
    }
    publish(ev);
    var known=false;
    if(ev.id){
      for(var i=0;i<activity.length;i++){ if(activity[i].id===ev.id){ activity[i]=ev; known=true; break; } }
    }
    if(!known){
      activity.unshift(ev);
      if(activity.length>400) activity.pop();
    }
    var f=$("feed"); if(f) renderFeed(f);
  }
  function statusHtml(ev){
    if(ev.status==="running") return '<span class="st-run"><span class="spin"></span>running…</span>';
    if(ev.status==="completed") return '<span class="st-ok">completed</span>'+(ev.duration_ms?'<span class="dur">'+ev.duration_ms+'ms</span>':'');
    if(ev.status==="failed") return '<span class="st-fail">failed</span>'+(ev.duration_ms?'<span class="dur">'+ev.duration_ms+'ms</span>':'');
    return ev.status?'<span class="t-dim">'+esc(ev.status)+'</span>':'';
  }
  // renderFeed touches only the rows that changed, so a row the operator has
  // opened (its output is DOM state, not part of the row's markup) stays open
  // and the feed does not jump as events arrive.
  function renderFeed(f){
    if(!activity.length){ f.innerHTML='<div class="empty">No tool calls yet. Drive the harness from an MCP client and calls stream here live.</div>'; return; }
    keyedRows(f, activity, evKey, function(ev){
      var kind=ev.type||"event", label=ev.tool_name||ev.title||kind, st=statusHtml(ev);
      var out=ev.payload&&ev.payload.output;
      var toggle=out?'<span class="outbtn" data-out="'+esc(evKey(ev))+'">▸ output</span>':'<span></span>';
      return '<div class="ev'+(ev.status==="running"?' running':'')+'">'+
        '<span class="lane '+esc(kind)+'"></span>'+
        '<span class="t">'+esc(fmtTime(ev.created_at||Date.now()))+'</span>'+
        '<span class="msg"><span class="nm">'+esc(label)+'</span>'+(st?' <span class="st">·</span> '+st:'')+'</span>'+
        toggle+'<span class="src">'+esc(ev.source||'')+'</span></div>';
    });
  }
  document.addEventListener("click", function(e){
    var btn=e.target.closest&&e.target.closest(".outbtn"); if(!btn) return;
    var row=btn.closest("[data-key]"); if(!row) return;
    var pre=row.querySelector("pre.out");
    if(pre){ row.removeChild(pre); btn.textContent="▸ output"; return; }
    var id=btn.getAttribute("data-out"), ev=activity.filter(function(a){ return evKey(a)===id; })[0];
    if(!ev||!ev.payload||!ev.payload.output) return;
    pre=document.createElement("pre"); pre.className="out"; pre.textContent=ev.payload.output;
    row.appendChild(pre); btn.textContent="▾ hide";
  });
  // Admin mutations (revoke key, delete/toggle webhook) via delegated clicks.
  document.addEventListener("click", function(e){
    if(!e.target.closest) return;
    var rv=e.target.closest("[data-revoke]");
    if(rv){ var kid=rv.getAttribute("data-revoke");
      if(confirm("Revoke this key? Any client-agent using it is rejected immediately.")){
        send("DELETE","/api/api-keys/"+encodeURIComponent(kid)).then(function(){ toast("Key revoked","the client-agent can no longer connect","med"); router(); }).catch(function(err){ toast("Revoke failed",err.message||String(err),"crit"); });
      } return; }
    var ad=e.target.closest("[data-authdoc]");
    if(ad){ var aid=ad.getAttribute("data-authdoc");
      download("/api/authorizations/"+encodeURIComponent(aid)+"/document","authorization-"+aid).catch(function(err){ toast("Download failed",err.message||String(err),"crit"); });
      return; }
    var dw=e.target.closest("[data-delwh]");
    if(dw){ var did=dw.getAttribute("data-delwh");
      if(confirm("Delete this alert webhook?")){
        send("DELETE","/api/alerts/"+encodeURIComponent(did)).then(function(){ toast("Webhook deleted","","med"); router(); }).catch(function(err){ toast("Delete failed",err.message||String(err),"crit"); });
      } return; }
    var tw=e.target.closest("[data-togglewh]");
    if(tw){ var tid=tw.getAttribute("data-togglewh");
      var row=(window._webhooks||[]).filter(function(x){ return x.id===tid; })[0]; if(!row) return;
      var body={ name:row.name, url:row.url, format:row.format, min_severity:row.min_severity||"", enabled:!row.enabled, event_types:row.event_types||[], discord_username:row.discord_username||"", discord_avatar_url:row.discord_avatar_url||"" };
      send("PUT","/api/alerts/"+encodeURIComponent(tid),body).then(function(){ toast(body.enabled?"Webhook enabled":"Webhook disabled","","info"); router(); }).catch(function(err){ toast("Update failed",err.message||String(err),"crit"); });
      return; }
  });
  function setStatus(live,text){
    $("pulse").className="dot"+(live?" on":""); $("statusText").textContent=text;
    $("railDot").className="dot"+(live?" on":""); $("railState").textContent=live?"live":text;
  }
  var streaming=false;
  function stream(){
    if(streaming) return; streaming=true;
    fetch("/api/activity/stream",{headers:headers()}).then(function(r){
      if(r.status===401){ showModal(true); streaming=false; return; }
      if(!r.ok||!r.body) throw new Error("stream "+r.status);
      setStatus(true,"live");
      var reader=r.body.getReader(), dec=new TextDecoder(), buf="";
      function pump(){ return reader.read().then(function(res){
        if(res.done) throw new Error("closed");
        buf+=dec.decode(res.value,{stream:true});
        var parts=buf.split("\n\n"); buf=parts.pop();
        parts.forEach(function(ch){ var line=ch.split("\n").find(function(l){return l.indexOf("data: ")===0;}); if(line){ try{ pushEvent(JSON.parse(line.slice(6))); }catch(e){} } });
        return pump();
      }); }
      return pump();
    }).catch(function(){ streaming=false; setStatus(false,"reconnecting…"); setTimeout(stream,3000); });
  }

