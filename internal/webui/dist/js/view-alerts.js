  // ---------- Alerts & security ----------
  function viewAlerts(){
    setCrumb("<b>Alerts &amp; security</b>");
    view().innerHTML=
      panel('Add alert webhook','<span class="meta">critical/high findings + security events are pushed here</span>',
        '<div class="form">'+
          '<input class="f" id="whName" placeholder="name" style="width:150px"/>'+
          '<input class="f" id="whURL" placeholder="https://… webhook, or syslog+tls://host:6514" style="width:300px"/>'+
          '<select id="whFmt"><option value="generic">generic JSON</option><option value="discord">Discord</option><option value="cef">CEF</option><option value="slack">Slack</option><option value="telegram">Telegram</option></select>'+
          '<input class="f" id="whChat" placeholder="Telegram chat id" style="width:170px" hidden/>'+
          '<input class="f" id="whTo" placeholder="to: a@example.com, b@example.com" style="width:240px" hidden/>'+
          '<input class="f" id="whFrom" placeholder="from" style="width:170px" hidden/>'+
          '<input class="f" id="whUser" placeholder="sign in as (optional)" style="width:160px" hidden/>'+
          '<input class="f" id="whSecret" type="password" autocomplete="off" placeholder="secret (optional)" style="width:190px"/>'+
        '</div>'+
        '<div class="form">'+
          '<select id="whKinds"><option value="">findings and security events</option><option value="finding_priority">priority decisions only</option></select>'+
          '<select id="whSev"><option value="">any severity</option><option value="low">low+</option><option value="medium">medium+</option><option value="high">high+</option><option value="critical">critical</option></select>'+
          '<select id="whMinPri" hidden><option value="act">act</option><option value="attend">attend+</option><option value="track">track+</option></select>'+
          '<label class="hint"><input type="checkbox" id="whEn" checked/> enabled</label>'+
          '<button class="btn go" id="whCreate">Add</button>'+
        '</div>'+
        '<div class="form" id="whCAWrap" hidden><textarea class="f mono" id="whCA" rows="3" spellcheck="false" style="width:560px" '+
          'placeholder="private CA (PEM, optional): the only roots this target is verified against"></textarea></div>'+
        '<div class="hint" id="whHint" style="padding:0 16px 12px"></div>')+
      '<div id="whTable">'+panel('Webhooks','','<div class="empty">Loading…</div>')+'</div>'+
      panel('Security &amp; anomaly feed','<span class="chip scope">live</span>','<div class="feed cap" id="secfeed"></div>');
    renderSecFeed($("secfeed"));
    api("/api/activity?limit=300").then(function(d){
      var have={}; secEvents.forEach(function(e){ if(e.id) have[e.id]=1; });
      (d.items||[]).forEach(function(ev){ if(Object.prototype.hasOwnProperty.call(SEC_SEV, ev.type||"") && !(ev.id&&have[ev.id])) secEvents.push(ev); });
      if(secEvents.length>200) secEvents=secEvents.slice(0,200);
      var s=$("secfeed"); if(s) renderSecFeed(s);
    }).catch(function(){});
    // shape shows the fields the chosen format and alert kind take.
    function isEmail(){ return /^smtps?:\/\//i.test($("whURL").value.trim()); }
    function shape(){
      var mail=isEmail(), tg=!mail&&$("whFmt").value==="telegram", pri=$("whKinds").value==="finding_priority";
      $("whChat").hidden=!tg; $("whMinPri").hidden=!pri; $("whSev").hidden=pri; $("whFmt").hidden=mail;
      $("whTo").hidden=$("whFrom").hidden=$("whUser").hidden=!mail;
      $("whCAWrap").hidden=!/^(https|syslog\+tls|smtps?):\/\//i.test($("whURL").value.trim());
      $("whSecret").placeholder=tg?"bot token":mail?"password (when signing in)":"secret (optional)";
      $("whURL").placeholder=tg?"https://api.telegram.org":"https://… webhook, syslog+tls://host:6514 or smtps://host";
      $("whHint").textContent=pri?"Sent when a finding's priority decision moves to the chosen level or above.":
        mail?"Sent as a plain-text email over TLS; a server without TLS is refused.":
        tg?"The bot token is sent once and never shown again.":"";
    }
    $("whFmt").onchange=shape; $("whKinds").onchange=shape; $("whURL").oninput=shape; shape();
    $("whCreate").onclick=function(){
      var name=$("whName").value.trim(), url=$("whURL").value.trim(), fmt=$("whFmt").value, pri=$("whKinds").value==="finding_priority";
      if(!name||!url){ toast("Missing fields","name and url are required","med"); return; }
      var options={};
      if(isEmail()){
        fmt="generic";
        if(!$("whTo").value.trim()||!$("whFrom").value.trim()){ toast("Missing fields","an email target needs its recipients and sender","med"); return; }
        options.to=$("whTo").value.trim(); options.from=$("whFrom").value.trim();
        if($("whUser").value.trim()) options.username=$("whUser").value.trim();
      } else if(fmt==="telegram"){
        if(!$("whChat").value.trim()||!$("whSecret").value){ toast("Missing fields","a Telegram target needs its chat id and bot token","med"); return; }
        options.chat_id=$("whChat").value.trim();
      }
      if(pri) options.min_priority=$("whMinPri").value;
      if(!$("whCAWrap").hidden&&$("whCA").value.trim()) options.tls_ca_pem=$("whCA").value.trim();
      var body={ name:name, url:url, format:fmt, min_severity:pri?"":$("whSev").value, enabled:$("whEn").checked,
        event_types:pri?["finding_priority"]:[], secret:$("whSecret").value, options:options };
      $("whCreate").disabled=true;
      send("POST","/api/alerts",body).then(function(){
        ["whName","whURL","whSecret","whChat","whTo","whFrom","whUser","whCA"].forEach(function(id){ $(id).value=""; }); shape();
        toast("Webhook added","","info"); loadWebhooks();
      }).catch(function(e){ toast("Add failed", e.message||String(e), "crit"); }).then(function(){ $("whCreate").disabled=false; });
    };
    // optionsText is what a target's options say, briefly.
    function optionsText(h){
      var o=h.options||{}, out=[];
      if(o.chat_id) out.push("chat "+o.chat_id);
      if(o.to) out.push("to "+[].concat(o.to).join(", "));
      (o.tls_ca||[]).forEach(function(c){ out.push("CA "+c.subject+" until "+String(c.not_after||"").slice(0,10)); });
      if((h.event_types||[]).indexOf("finding_priority")>=0) out.push("priority "+(o.min_priority||"act")+"+");
      return out.join(" · ");
    }
    function loadWebhooks(){
      api("/api/alerts").then(function(d){
        var items=d.items||[]; window._webhooks=items;
        $("whTable").innerHTML=panel('Webhooks','<span>'+items.length+'</span>',
          '<table><thead><tr><th>Name</th><th>URL</th><th>Format</th><th>Min severity</th><th>Status</th><th>Last</th><th></th></tr></thead><tbody>'+
          (items.length?items.map(function(h){
            return '<tr><td>'+esc(h.name||"")+'</td><td class="t-dim mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(h.url||"")+'</td><td><span class="chip">'+esc(h.format||"")+'</span> <span class="t-faint">'+esc(optionsText(h))+'</span></td><td class="t-dim">'+esc(h.min_severity||"any")+'</td><td>'+(h.enabled?'<span class="chip enabled">enabled</span>':'<span class="chip">disabled</span>')+'</td><td class="t-faint">'+esc(h.last_status||"—")+'</td><td><button class="btn" data-togglewh="'+esc(h.id)+'">'+(h.enabled?'Disable':'Enable')+'</button> <button class="btn danger" data-delwh="'+esc(h.id)+'">Delete</button></td></tr>';
          }).join(""):'<tr><td colspan="7" class="empty">No webhooks yet. Add one to receive alerts for high-value findings and security events.</td></tr>')+
          '</tbody></table>');
      }).catch(fail);
    }
    loadWebhooks();
  }

