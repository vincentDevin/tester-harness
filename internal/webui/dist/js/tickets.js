  // ---------- tickets ----------
  // A finding filed as a ticket with a configured tracker, by hand: the
  // operator sees exactly what will be sent, then files it, and the ticket's
  // link stays on the finding. Nothing files a ticket on its own.
  var TICKET_PRE='class="mono" style="white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px; border-top:1px solid var(--line-soft)"';

  // ticketLink is a filed ticket, linked when the tracker gave a web address.
  function ticketLink(t){
    var label=esc(t.tracker)+' '+esc(t.external_id);
    return /^https?:\/\//i.test(t.url||"") ? '<a href="'+esc(t.url)+'" target="_blank" rel="noopener noreferrer">'+label+'</a>' : label;
  }

  // loadFindingTickets shows the finding's tickets and, when trackers are
  // configured, the form that previews and files one.
  function loadFindingTickets(f){
    var el=$("fTickets"), url="/api/vulnerabilities/"+encodeURIComponent(f.id);
    if(!el) return;
    Promise.all([api("/api/trackers"), api(url+"/tickets")]).then(function(r){
      var trackers=r[0].items||[], filed=r[1].items||[];
      el.innerHTML=panel('Tickets','<span class="t-dim">filed by hand, once per tracker; what is sent is shown first</span>',
        (filed.length
          ? '<table><thead><tr><th>Ticket</th><th>Filed by</th><th>When</th></tr></thead><tbody id="kFiled">'+filed.map(function(t){
              return '<tr><td>'+ticketLink(t)+'</td><td>'+esc(t.created_by)+'</td><td class="t-faint">'+esc(fmtDate(t.created_at))+'</td></tr>';
            }).join("")+'</tbody></table>'
          : '')+
        (trackers.length
          ? '<div class="form"><select class="f" id="kTracker">'+trackers.map(function(t){
              return '<option value="'+esc(t.name)+'">'+esc(t.name)+' ('+esc(t.kind)+', '+esc(t.host)+')</option>';
            }).join("")+'</select><button class="btn" id="kPreview">Preview the ticket</button></div><div id="kOut" hidden></div>'
          : '<div class="empty">No trackers are configured: add one under <span class="mono">trackers:</span> in the configuration file.</div>'));
      if(trackers.length) wireTickets(f, url);
    }).catch(function(){});
  }

  function wireTickets(f, url){
    var out=$("kOut"), preview=null;
    $("kPreview").onclick=function(){
      $("kPreview").disabled=true;
      send("POST", url+"/ticket/preview", {tracker:$("kTracker").value}).then(function(p){ preview=p; show(p); },
        function(e){ out.hidden=false; out.textContent="Not previewed: "+e.message; })
        .then(function(){ $("kPreview").disabled=false; });
    };
    // show lays out the preview; the tracker's and the finding's text goes in
    // as text, never as markup.
    function show(p){
      out.hidden=false;
      out.innerHTML='<div class="kv">'+
          '<div class="k">Goes to</div><div class="v"><span class="mono">'+esc(p.tracker.host)+'</span> <span class="t-dim">('+esc(p.tracker.name)+', '+esc(p.tracker.kind)+')</span></div>'+
          '<div class="k">Title</div><div class="v" id="kTitle"></div>'+
          (p.priority?'<div class="k">Priority</div><div class="v">'+esc(p.priority)+'</div>':'')+
          (p.due_date?'<div class="k">Due</div><div class="v">'+esc(p.due_date)+'</div>':'')+
        '</div>'+
        '<pre id="kBody" '+TICKET_PRE+'></pre>'+
        '<details style="padding:8px 16px"><summary class="hint">The request body, exactly as it is sent</summary><pre id="kPayload" '+TICKET_PRE+'></pre></details>'+
        (p.filed
          ? '<div class="form"><span>Already filed as '+ticketLink(p.filed)+' by '+esc(p.filed.created_by)+'.</span></div>'
          : '<div class="form"><input class="f" id="kBy" placeholder="your name" style="width:150px"/><button class="btn go" id="kFile">File this ticket</button></div>');
      $("kTitle").textContent=p.title;
      $("kBody").textContent=p.body;
      $("kPayload").textContent=JSON.stringify(p.payload, null, 2);
      if($("kFile")) $("kFile").onclick=file;
    }
    function file(){
      var by=$("kBy").value.trim();
      if(!by){ toast("Missing name","who is filing this ticket","med"); return; }
      $("kFile").disabled=true;
      send("POST", url+"/ticket", {tracker:preview.tracker.name, by:by, generated_at:preview.generated_at, sha256:preview.sha256}).then(function(r){
        toast("Ticket filed", r.ticket.tracker+" "+r.ticket.external_id, "info");
        loadFindingTickets(f);
      }, function(e){ toast("Not filed", e.message, "crit"); $("kFile").disabled=false; });
    }
  }
