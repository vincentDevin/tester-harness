  // ---------- engagement control: hold, release, abort ----------
  // A held engagement is unmistakable: nothing new that reaches the target
  // starts until it is released. Abort ends the engagement for good.
  function engControl(e){
    var live=e.status==="in_progress"||e.status==="planned";
    if(e.held_at) return '<div class="verdict wait"><div><div class="ttl">Held since '+esc(fmtDate(e.held_at))+(e.held_by?' by '+esc(e.held_by):'')+'</div>'+
        '<div class="exp">Nothing new that reaches the target starts until the engagement is released. Reading and planning still run.'+
        (e.hold_reason?' Reason: '+esc(e.hold_reason):'')+'</div></div></div>'+
      (live?'<div class="form"><input class="f" id="ctlBy" placeholder="by" style="width:140px"/>'+
        '<button class="btn go" id="ctlRelease">Release</button>'+
        '<input class="f" id="ctlReason" placeholder="reason to abort" style="width:260px"/>'+
        '<button class="btn danger" id="ctlAbort">Abort</button></div>':'');
    if(!live) return '';
    return '<div class="form"><input class="f" id="ctlReason" placeholder="reason" style="width:260px"/>'+
      '<input class="f" id="ctlBy" placeholder="by" style="width:140px"/>'+
      '<label class="hint"><input type="checkbox" id="ctlStop"/> also stop running tools</label>'+
      '<button class="btn" id="ctlHold">Hold</button><button class="btn danger" id="ctlAbort">Abort</button></div>';
  }
  function heldChip(e){ return e.held_at?' <span class="chip scope" title="'+esc(e.hold_reason||"")+'">held</span>':''; }
  function wireEngControl(id){
    var path="/api/engagements/"+encodeURIComponent(id);
    function reason(what){ var r=$("ctlReason").value.trim(); if(!r) toast("Missing reason","say why the engagement is "+what,"med"); return r; }
    function act(btn, method, url, body, done){
      btn.disabled=true;
      send(method, url, body).then(function(){ toast(done,"","info"); router(); },
        function(err){ toast("Not done", err.message||String(err), "crit"); btn.disabled=false; });
    }
    var b;
    if((b=$("ctlHold"))) b.onclick=function(){
      var r=reason("held"); if(!r) return;
      act(this,"POST",path+"/hold",{ reason:r, by:$("ctlBy").value.trim(), stop_running:$("ctlStop").checked },"Engagement held");
    };
    if((b=$("ctlRelease"))) b.onclick=function(){ act(this,"DELETE",path+"/hold",{ by:$("ctlBy").value.trim() },"Engagement released"); };
    if((b=$("ctlAbort"))) b.onclick=function(){
      var r=reason("aborted"); if(!r) return;
      if(!confirm("Abort engagement #"+id+"? It ends for good: nothing more runs against the target.")) return;
      act(this,"POST",path+"/abort",{ reason:r, by:$("ctlBy").value.trim() },"Engagement aborted");
    };
  }
