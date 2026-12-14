  // ---------- terminal ----------
  // The engagement's tmux sessions in its sandbox. A session's pane is
  // watched here as it changes: the harness reads it only while it is
  // watched, so the stream is opened on Watch and closed on Stop, on
  // watching another session, and on leaving the page. A command line is
  // sent through the gate an agent's tmux-send goes through, signed or
  // attested. Pane text comes from the target: it is drawn as text nodes,
  // keeping only the 16 SGR colours and bold.
  var termWatch=null;

  function loadEngTerminal(id, status){
    var el=$("engTerminal"); if(!el) return;
    api("/api/engagements/"+id+"/terminal").then(function(r){
      var sessions=r.sessions||[], body;
      if(!r.sandbox) body='<div class="empty">No sandbox is running for this engagement. Its tmux sessions show here once one runs; the agent starts them with <b>tmux-send</b>.</div>';
      else if(!sessions.length) body='<div class="empty">The sandbox has no tmux session for this engagement yet.</div>';
      else body='<table><thead><tr><th>Session</th><th>Windows</th><th>Attached</th><th>Last active</th><th></th></tr></thead><tbody>'+
        sessions.map(function(s){
          return '<tr><td class="mono">'+esc(s.name)+'</td><td>'+esc(s.windows)+'</td><td class="t-dim">'+(s.attached?"yes":"no")+'</td>'+
            '<td class="t-faint">'+esc(fmtDate(s.activity))+'</td><td><button class="btn" data-term-watch="'+esc(s.name)+'">Watch</button></td></tr>';
        }).join("")+'</tbody></table>';
      el.innerHTML=panel('Terminal','<span>'+sessions.length+'</span> <button class="btn" id="termRefresh">Refresh</button>',
        body+'<div id="termView" hidden></div>');
      $("termRefresh").onclick=function(){ stopWatching(); loadEngTerminal(id, status); };
      el.querySelectorAll("[data-term-watch]").forEach(function(b){
        b.onclick=function(){ watchSession(id, b.getAttribute("data-term-watch"), status); };
      });
    }).catch(function(e){
      var el=$("engTerminal"); if(!el) return;
      var msg=String(e&&e.message||e)==="http 503"?"The terminal is unavailable here (it needs a sandbox and Postgres).":"Could not load: "+(e&&e.message||e);
      el.innerHTML=panel('Terminal','','<div class="empty">'+esc(msg)+'</div>');
    });
  }

  function stopWatching(){
    if(termWatch){ termWatch.ctl.abort(); termWatch=null; }
    var v=$("termView"); if(v){ v.hidden=true; v.innerHTML=""; }
  }

  // watchSession streams session's pane into the panel, with the form that
  // sends it a line unless the engagement has finished.
  function watchSession(id, session, status){
    stopWatching();
    var v=$("termView"); if(!v) return;
    var open=status!=="complete"&&status!=="aborted";
    v.innerHTML='<div class="term-head"><b class="mono">'+esc(session)+'</b> <span class="t-faint" id="termAt">connecting…</span>'+
        '<button class="btn" id="termStop" style="margin-left:auto">Stop watching</button></div>'+
      '<pre class="term" id="termPane"></pre><div class="term-err" id="termErr" hidden></div>'+
      (open?'<div class="form"><input class="f mono" id="termLine" placeholder="command line to send" style="flex:1"/>'+
        '<label class="t-dim"><input type="checkbox" id="termEnter" checked/> press Enter</label></div>'+
        signForm("term-send","Send","note for the record (optional)"):'');
    v.hidden=false;
    $("termStop").onclick=stopWatching;
    var base="/api/engagements/"+encodeURIComponent(id)+"/terminal/"+encodeURIComponent(session);
    if(open) wireTermSend(base, session);

    var ctl=new AbortController(), w={ ctl:ctl, session:session };
    termWatch=w;
    current().leave(function(){ if(termWatch===w) stopWatching(); });
    fetch(base+"/stream",{ headers:headers(), signal:ctl.signal }).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      if(!r.ok||!r.body) return r.text().then(function(t){ var j={}; try{ j=JSON.parse(t); }catch(e){} throw new Error(j.error||("http "+r.status)); });
      var reader=r.body.getReader(), dec=new TextDecoder(), buf="";
      function pump(){ return reader.read().then(function(res){
        if(res.done) throw new Error("the stream closed");
        buf+=dec.decode(res.value,{stream:true});
        var parts=buf.split("\n\n"); buf=parts.pop();
        parts.forEach(function(ch){
          var line=ch.split("\n").find(function(l){ return l.indexOf("data: ")===0; });
          if(line&&termWatch===w){ try{ drawFrame(JSON.parse(line.slice(6))); }catch(e){} }
        });
        return pump();
      }); }
      return pump();
    }).catch(function(e){
      if(ctl.signal.aborted||termWatch!==w) return;
      var err=$("termErr"); if(err){ err.textContent="Not watching: "+(e&&e.message||e); err.hidden=false; }
    });
  }

  function drawFrame(f){
    var pane=$("termPane"), at=$("termAt"), err=$("termErr"); if(!pane) return;
    if(at) at.textContent="as of "+fmtDate(f.at);
    if(err){ err.textContent=f.error||""; err.hidden=!f.error; }
    if(f.error) return;
    var follow=pane.scrollTop+pane.clientHeight>=pane.scrollHeight-4;
    paneNodes(pane, f.text||"");
    if(follow) pane.scrollTop=pane.scrollHeight;
  }

  // paneNodes draws pane text into el as text nodes. The 16 SGR colours,
  // foreground and background, and bold become classes; 256-colour and true
  // colour are dropped, as is every other escape sequence and control
  // character.
  var PANE_SEQ=/\x1b\[([0-9;:]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]?/g;
  function paneNodes(el, text){
    el.textContent="";
    var fg=null, bg=null, bold=false, last=0, m;
    function put(s){
      s=s.replace(/[\x00-\x08\x0b-\x1f\x7f]/g,"");
      if(!s) return;
      if(fg===null&&bg===null&&!bold){ el.appendChild(document.createTextNode(s)); return; }
      var span=document.createElement("span");
      span.className=[fg===null?"":"t-fg"+fg, bg===null?"":"t-bg"+bg, bold?"t-bold":""].join(" ").trim();
      span.textContent=s;
      el.appendChild(span);
    }
    PANE_SEQ.lastIndex=0;
    while((m=PANE_SEQ.exec(text))){
      put(text.slice(last, m.index)); last=PANE_SEQ.lastIndex;
      if(m[2]!=="m") continue;
      var p=(m[1]||"0").split(/[;:]/).map(Number);
      for(var i=0;i<p.length;i++){
        var n=p[i];
        if(n===0){ fg=bg=null; bold=false; }
        else if(n===1) bold=true;
        else if(n===22) bold=false;
        else if(n>=30&&n<=37) fg=n-30;
        else if(n>=90&&n<=97) fg=n-82;
        else if(n===39) fg=null;
        else if(n>=40&&n<=47) bg=n-40;
        else if(n>=100&&n<=107) bg=n-92;
        else if(n===49) bg=null;
        else if(n===38||n===48) i+=p[i+1]===5?2:p[i+1]===2?4:1;
      }
    }
    put(text.slice(last));
  }

  function wireTermSend(base, session){
    function line(){ return $("termLine").value; }
    wireSignForm("term-send", {
      prepare:base+"/send/prepare", optional:true, failTitle:"Not sent",
      check:function(){
        var l=line();
        if(!l.trim()){ toast("Missing command","type the line to send","med"); return false; }
        if(/[\r\n]/.test(l)){ toast("One line","send each line on its own","med"); return false; }
        return true;
      },
      confirm:function(){ return "Send this line to "+session+"?\n\n"+line(); },
      body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att, command:line() }; },
      attest:function(by){ return { by:by }; },
      post:function(b){ return send("POST", base+"/send", Object.assign({ command:line(), enter:$("termEnter").checked }, b)); },
      done:function(r){
        if(r.approval_id){ toast("Held for approval","#"+r.approval_id+" waits in the inbox; the line runs once it is approved","med"); return; }
        toast("Sent", r.command||"", "info");
        $("termLine").value="";
      }
    });
  }
