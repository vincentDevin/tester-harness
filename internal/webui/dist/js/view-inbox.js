  // ---------- Inbox ----------
  // What waits on an operator, live from the stream: held actions to approve
  // or deny, and the agent's questions and checkpoints to answer. Each is
  // settled with a key held here, with harness-signoff, or by a typed name.
  // Countdowns are display only: an unanswered request expires on the server,
  // which announces it.
  var PENDING = "/api/approvals?status=pending", OPEN_CHECKPOINTS = "/api/checkpoints?status=open";
  var CAP_STAGED = "/api/capabilities?status=staged";

  // The nav badge counts both, read through the store and refreshed by their
  // events.
  function inboxBadge(){
    Promise.all([store.get(PENDING), store.get(OPEN_CHECKPOINTS), store.get(CAP_STAGED).catch(function(){return {revisions:[]};})]).then(function(r){
      var n=(r[0].items||[]).length+(r[1].items||[]).length+(r[2].revisions||[]).length, b=$("inboxBadge");
      b.textContent=n; b.hidden=!n;
    }, function(){});
  }
  bus.on("*", function(ev){ if(/^(approval|checkpoint|capability)_/.test(ev.type||"")) inboxBadge(); });

  function countdown(iso){
    var s=Math.round((new Date(iso).getTime()-Date.now())/1000);
    if(s<=0) return "expiring";
    return (s>=60?Math.floor(s/60)+"m ":"")+(s%60)+"s left";
  }
  // A deviation is a call the signed RoE did not anticipate; it says so.
  function deviationHTML(a){
    if(!a.deviation) return "";
    return '<div class="k">Deviation</div><div class="v"><span class="chip planned">'+esc(a.deviation)+' deviation</span> '+
      '<span class="t-dim">the signed RoE did not anticipate this; approving it counts against the deviation budget</span></div>';
  }
  // A request the RoE makes strict needs more than one typed name: a quorum of
  // distinct operators, or signed decisions only, never by the RoE's signer
  // nor by the operator whose own action is held.
  function strictHTML(a){
    var out="";
    if(a.required_approvals>1) out+='<div class="k">Quorum</div><div class="v"><span class="chip ask">'+esc(a.approvals||0)+' of '+esc(a.required_approvals)+'</span> '+
      '<span class="t-dim">distinct operators must approve; any denial denies it</span></div>';
    if(a.excluded_operator_id) out+='<div class="k">Separation of duties</div><div class="v"><span class="t-dim">decisions must be signed, and not by the operator who signed the RoE</span></div>';
    if(a.requested_by_operator_id && strict(a)) out+='<div class="k">Sent by an operator</div><div class="v"><span class="t-dim">the operator who sent it may not decide it</span></div>';
    return out;
  }
  function strict(a){ return a.required_approvals>1 || !!a.excluded_operator_id; }
  // An agent's alert-destination change carries only the masked URL and its
  // digest. The full URL is read from the target it names, which only
  // operators can see, and inserted as text.
  function destID(a){ var g=a.args||{}; return a.tool_name==="alert_webhooks" ? String(g.webhook_id||g.id||"") : ""; }
  function destHTML(a){
    var id=destID(a);
    return id?'<div class="k">Destination</div><div class="v mono" data-dest="'+esc(id)+'">…</div>':"";
  }
  function approvalBlock(a){
    var id=esc(a.id);
    return '<div>'+panel('#'+id+' <span class="mono">'+esc(a.tool_name)+'</span>',
      (a.deviation?'<span class="chip planned">deviation</span> ':'')+
      (a.required_approvals>1?'<span class="chip ask">'+esc(a.approvals||0)+' of '+esc(a.required_approvals)+'</span> ':'')+
      '<span class="chip ask">'+esc(a.rule||"approval")+'</span> <span class="t-dim" data-expires="'+esc(a.expires_at)+'">'+esc(countdown(a.expires_at))+'</span>',
      '<div class="kv">'+
        '<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(a.engagement_id)+'">#'+esc(a.engagement_id)+'</a>'+
          (a.roe_id?' <span class="t-dim">under RoE #'+esc(a.roe_id)+'</span>':' <span class="t-faint">no RoE in force</span>')+'</div>'+
        '<div class="k">Why it is held</div><div class="v">'+esc(a.reason||"—")+'</div>'+destHTML(a)+deviationHTML(a)+strictHTML(a)+
        '<div class="k">Arguments</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(a.args||{}, null, 2))+'</pre></div>'+
        '<div class="k">Requested</div><div class="v">'+esc(fmtDate(a.requested_at))+'</div>'+
      '</div>'+
      '<div class="form"><label class="hint"><input type="radio" name="dec-'+id+'" value="approve"/> approve</label>'+
        '<label class="hint"><input type="radio" name="dec-'+id+'" value="deny" checked/> deny</label></div>'+
      signForm("approval-"+a.id, "Decide #"+a.id, "note for the agent (optional)"))+'</div>';
  }
  function checkpointBlock(c){
    var id=esc(c.id), opts=c.options||[];
    return '<div>'+panel(esc(c.title)+' <span class="t-dim">· '+esc(c.kind)+' #'+id+'</span>',
      (c.blocking?'<span class="chip scope">holds the engagement</span> ':'')+'<span class="t-dim">'+esc(fmtDate(c.created_at))+'</span>',
      '<div class="kv">'+
        '<div class="k">Engagement</div><div class="v"><a data-go="/engagements/'+esc(c.engagement_id)+'">#'+esc(c.engagement_id)+'</a></div>'+
        '<div class="k">Question</div><div class="v" style="white-space:pre-wrap">'+esc(c.question)+'</div>'+
        (c.context?'<div class="k">Where it stands</div><div class="v"><pre class="block" style="padding:0">'+esc(JSON.stringify(c.context, null, 2))+'</pre></div>':'')+
      '</div>'+
      '<div class="form" style="flex-direction:column; align-items:stretch">'+
        (opts.length?'<div>'+opts.map(function(o){
          return '<label class="hint" style="margin-right:12px"><input type="radio" name="cp-'+id+'" value="'+esc(o)+'"/> '+esc(o)+'</label>';
        }).join("")+'</div>':'')+
        '<textarea class="f" data-answer="'+id+'" rows="3" placeholder="your answer: the agent acts on exactly this"></textarea>'+
      '</div>'+
      signForm("checkpoint-"+c.id, "Answer #"+c.id, "attestation (optional)"))+'</div>';
  }

  // A staged capability revision is a pending decision: the console shows the
  // exact diff, provenance and hash; reload needs a signed adoption, and reject
  // is recorded with its rationale.
  function capabilityBlock(c){
    var id=esc(c.id), prov=c.provenance||{};
    return '<div>'+panel(esc(c.kind)+' <span class="mono">'+esc(c.name)+'</span>',
      '<span class="chip warn">revision #'+id+'</span>'+(c.behavior_changing?' <span class="chip ask">behavior-changing</span>':' <span class="chip planned">documentation</span>'),
      '<div class="kv">'+
        '<div class="k">Provenance</div><div class="v">'+(prov.lesson_id?'lesson #'+esc(prov.lesson_id):'engagement #'+esc(prov.engagement_id||"—"))+
          (prov.rationale?' · '+esc(prov.rationale):'')+'</div>'+
        '<div class="k">Content hash</div><div class="v mono" style="word-break:break-all">'+esc(c.content_sha256||"")+'</div>'+
        '<div class="k">Proposed</div><div class="v">'+esc(c.proposed_by||"")+' · '+esc(fmtDate(c.proposed_at))+'</div>'+
        '<div class="k">Gates</div><div class="v mono" style="font-size:11px">'+esc(JSON.stringify(c.gate_results||{}))+'</div>'+
        '<div class="k">Diff</div><div class="v"><pre class="block" style="padding:0; white-space:pre-wrap">'+esc(c.diff||"")+'</pre></div>'+
      '</div>'+
      signForm("capability-"+c.id, "Reload #"+c.id, "what you checked in the diff")+
      '<div class="form"><input class="f" data-cap-note="'+id+'" placeholder="rejection rationale" style="width:260px"/>'+
      '<input class="f" data-cap-by="'+id+'" placeholder="your name" style="width:120px"/><button class="btn danger" data-cap-reject="'+id+'">Reject</button></div>')+'</div>';
  }

  // loopState renders what is live: active capability revisions and each open
  // engagement with hold/abort controls, from the same surface as the inbox.
  function loopState(){
    var box=$("inboxLoop"); if(!box) return;
    Promise.all([
      current().get("/api/engagements?limit=100").catch(function(){ return {items:[]}; }),
      current().get("/api/capabilities").catch(function(){ return {active:[], revisions:[]}; })
    ]).then(function(r){
      if(!$("inboxLoop") || !current().alive()) return;
      var engs=(r[0].items||[]).filter(function(e){ return e.status==="planned"||e.status==="in_progress"; });
      var caps=r[1]||{}, active=caps.active||[], revs=caps.revisions||[];
      var activeRows=active.map(function(a){
        return '<tr><td class="mono">'+esc(a.kind)+'</td><td>'+esc(a.name)+'</td>'+
          '<td class="mono t-faint" title="'+esc(a.content_sha256||"")+'">'+esc(String(a.content_sha256||"").slice(0,12))+'</td>'+
          '<td class="t-faint">'+esc(a.decided_at?fmtDate(a.decided_at):"—")+'</td></tr>';
      }).join("");
      var last=active.reduce(function(m,a){ return a.decided_at&&(!m||a.decided_at>m)?a.decided_at:m; },"");
      var rows=engs.map(function(e){
        var id=esc(e.id), held=!!e.held_at;
        var controls=held
          ? '<input class="f" data-loop-by="'+id+'" placeholder="by" style="width:110px"/><button class="btn go" data-loop-release="'+id+'">Release</button>'+
            '<input class="f" data-loop-reason="'+id+'" placeholder="reason to abort" style="width:170px"/><button class="btn danger" data-loop-abort="'+id+'">Abort</button>'
          : '<input class="f" data-loop-reason="'+id+'" placeholder="reason" style="width:170px"/>'+
            '<input class="f" data-loop-by="'+id+'" placeholder="by" style="width:110px"/>'+
            '<label class="hint"><input type="checkbox" data-loop-stop="'+id+'"/> stop running tools</label>'+
            '<button class="btn" data-loop-hold="'+id+'">Hold</button><button class="btn danger" data-loop-abort="'+id+'">Abort</button>';
        return '<tr><td>#'+id+' <span class="t-dim">'+esc(e.name||"")+'</span></td>'+
          '<td><span class="chip '+esc(e.status||"")+'">'+esc(e.status||"")+'</span>'+heldChip(e)+'</td>'+
          '<td><div class="form" style="padding:0">'+controls+'</div></td></tr>';
      }).join("");
      box.innerHTML=panel('Live run state', last?'<span class="t-faint">last reload '+esc(fmtDate(last))+'</span>':'<span class="t-faint">no reload yet</span>',
        '<table><thead><tr><th>Active capability</th><th>Name</th><th>Hash</th><th>Reloaded</th></tr></thead><tbody>'+
        (activeRows||'<tr><td colspan="4" class="empty">No capability revisions are active; the compiled capability layer is in force.</td></tr>')+'</tbody></table>'+
        '<div class="hint" style="padding:10px 16px">Open engagements: '+engs.length+'. An unanswered gate holds the loop; holding an engagement stops new calls at its next gate.</div>'+
        '<table><thead><tr><th>Engagement</th><th>State</th><th>Run control</th></tr></thead><tbody>'+
        (rows||'<tr><td colspan="3" class="empty">No engagement is live.</td></tr>')+'</tbody></table>');
      function val(sel){ var el=document.querySelector(sel); return el?el.value.trim():""; }
      Array.prototype.forEach.call(box.querySelectorAll('[data-loop-hold]'), function(b){
        b.onclick=function(){
          var id=b.getAttribute('data-loop-hold'), reason=val('[data-loop-reason="'+id+'"]');
          if(!reason){ toast("Missing reason","say why the engagement is held","med"); return; }
          send("POST","/api/engagements/"+id+"/hold",{reason:reason, by:val('[data-loop-by="'+id+'"]'), stop_running:!!document.querySelector('[data-loop-stop="'+id+'"]').checked})
            .then(function(){ toast("Engagement held","#"+id,"info"); loopState(); }, function(e){ toast("Not held", e.message, "crit"); });
        };
      });
      Array.prototype.forEach.call(box.querySelectorAll('[data-loop-release]'), function(b){
        b.onclick=function(){
          var id=b.getAttribute('data-loop-release');
          send("DELETE","/api/engagements/"+id+"/hold",{by:val('[data-loop-by="'+id+'"]')})
            .then(function(){ toast("Engagement released","#"+id,"info"); loopState(); }, function(e){ toast("Not released", e.message, "crit"); });
        };
      });
      Array.prototype.forEach.call(box.querySelectorAll('[data-loop-abort]'), function(b){
        b.onclick=function(){
          var id=b.getAttribute('data-loop-abort'), reason=val('[data-loop-reason="'+id+'"]');
          if(!reason){ toast("Missing reason","say why the engagement is aborted","med"); return; }
          if(!confirm("Abort engagement #"+id+"? Nothing more runs against its target.")) return;
          send("POST","/api/engagements/"+id+"/abort",{reason:reason, by:val('[data-loop-by="'+id+'"]')})
            .then(function(){ toast("Engagement aborted","#"+id,"info"); loopState(); }, function(e){ toast("Not aborted", e.message, "crit"); });
        };
      });
    });
  }

  function viewInbox(){
    var m=current();
    setCrumb("<b>Inbox</b>");
    view().innerHTML='<div class="hint" style="padding:0 2px 10px">What waits on an operator. Approving a held action runs it at once; denying refuses it. An answer goes to the agent as written. Unanswered requests expire.</div>'+
      '<div id="inboxLoop"></div><div id="inboxCapabilities"></div><div id="inboxCheckpoints"></div><div id="inboxList"><div class="panel"><div class="empty">Loading…</div></div></div>';
    function approve(id){ var r=document.querySelector('input[name="dec-'+id+'"]:checked'); return !!r && r.value==="approve"; }
    function choice(id){ var r=document.querySelector('input[name="cp-'+id+'"]:checked'); return r?r.value:""; }
    function answer(id){ var t=document.querySelector('[data-answer="'+id+'"]'); return t?t.value.trim():""; }
    function wireApproval(a){
      wireSignForm("approval-"+a.id, {
        prepare:"/api/approvals/"+a.id+"/decision/prepare",
        submit:"/api/approvals/"+a.id+"/decision",
        optional:true,
        signedOnly:strict(a),
        check:function(){ return true; },
        confirm:function(){
          if(!approve(a.id)) return "Deny #"+a.id+" ("+a.tool_name+")? The agent is refused.";
          return "Approve #"+a.id+" ("+a.tool_name+")? "+(a.required_approvals>1?"Your approval counts toward the quorum; the call runs once it is met.":"The held call runs at once.");
        },
        body:function(op, kid, note){ return { operator:op, key_id:kid, approved:approve(a.id), note:note }; },
        attest:function(by, note){ return { approved:approve(a.id), decided_by:by, note:note }; },
        done:function(r){
          toast("#"+a.id+" "+r.status, r.status==="pending"&&r.required_approvals>1?(r.approvals+" of "+r.required_approvals+" approvals"):(r.assurance||""), "info");
          load();
        }
      });
    }
    function wireCheckpoint(c){
      var url="/api/checkpoints/"+c.id+"/answer";
      wireSignForm("checkpoint-"+c.id, {
        prepare:url+"/prepare",
        optional:true,
        check:function(){
          if(answer(c.id)||choice(c.id)) return true;
          toast("No answer","write an answer or pick an option","med"); return false;
        },
        confirm:function(){ return "Answer \""+c.title+"\"?"+(c.blocking?" The engagement is released once it is answered.":""); },
        body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att, answer:answer(c.id), choice:choice(c.id) }; },
        attest:function(by){ return { answered_by:by }; },
        post:function(b){
          var body={ answer:answer(c.id), choice:choice(c.id) };
          if(b.envelope) body.envelope=b.envelope; else body.answered_by=b.answered_by;
          return send("POST", url, body);
        },
        done:function(){ toast("Answered #"+c.id, c.blocking?"the engagement is released":"", "info"); load(); }
      });
    }
    // wire binds each block's form once; a block that was rebuilt is bound again.
    function wire(prefix, items, fn){
      items.forEach(function(it){
        var box=document.querySelector('[data-sign="'+prefix+it.id+'"]');
        if(box && !box.hasAttribute("data-wired")) fn(it);
      });
    }
    function fillDest(){
      if(!document.querySelector("[data-dest]")) return;
      m.get("/api/alerts").then(function(d){
        if(!m.alive()) return;
        var by={}; (d.items||[]).forEach(function(h){ by[h.id]=h; });
        Array.prototype.forEach.call(document.querySelectorAll("[data-dest]"), function(el){
          var h=by[el.getAttribute("data-dest")];
          el.textContent=h?h.url+(h.enabled?"":"  (disabled)"):"no such target";
        });
      }, function(){});
    }
    function wireCapability(c){
      var url="/api/capabilities/"+c.id;
      wireSignForm("capability-"+c.id, {
        prepare:url+"/adopt/prepare",
        submit:url+"/adopt",
        signedOnly:true,
        check:function(){ return true; },
        confirm:function(){ return "Reload capability revision #"+c.id+" ("+c.kind+" "+c.name+")? It swaps into the running layer at once and is recorded on the audit chain."; },
        body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att }; },
        post:function(b){ return send("POST", url+"/adopt", { envelope:b.envelope }); },
        done:function(r){ toast("Reloaded", r.kind+" "+r.name, "info"); load(); }
      });
      var btn=document.querySelector('[data-cap-reject="'+c.id+'"]');
      if(btn) btn.onclick=function(){
        var note=(document.querySelector('[data-cap-note="'+c.id+'"]')||{}).value||"";
        var by=(document.querySelector('[data-cap-by="'+c.id+'"]')||{}).value||"";
        send("POST", url+"/reject", { by:by, note:note }).then(function(){
          toast("Rejected", "revision #"+c.id, "info"); load();
        }, function(e){ toast("Not rejected", e.message, "crit"); });
      };
    }
    function load(){
      Promise.all([m.get(OPEN_CHECKPOINTS), m.get(PENDING), m.get(CAP_STAGED).catch(function(){ return {revisions:[]}; })]).then(function(r){
        var cps=r[0].items||[], aps=r[1].items||[], caps=r[2].revisions||[];
        var cpList=$("inboxCheckpoints"), apList=$("inboxList"), capList=$("inboxCapabilities");
        if(cps.length){ keyedRows(cpList, cps, function(c){ return c.id; }, checkpointBlock); wire("checkpoint-", cps, wireCheckpoint); }
        else cpList.innerHTML="";
        if(caps.length){ keyedRows(capList, caps, function(c){ return c.id; }, capabilityBlock); wire("capability-", caps, wireCapability); }
        else capList.innerHTML="";
        if(aps.length){ keyedRows(apList, aps, function(a){ return a.id; }, approvalBlock); wire("approval-", aps, wireApproval); fillDest(); }
        else apList.innerHTML=(cps.length||caps.length)?"":panel('Nothing waiting','','<div class="empty">No held actions, questions or capability revisions are waiting for an operator.</div>');
      }).catch(fail);
    }
    var later=null;
    m.on("*", function(ev){
      if(!/^(approval|checkpoint|capability)_/.test(ev.type||"")) return;
      clearTimeout(later); later=setTimeout(function(){ if(m.alive()){ load(); loopState(); } }, 200);
    });
    var tick=setInterval(function(){
      if(!m.alive()){ clearInterval(tick); return; }
      Array.prototype.forEach.call(document.querySelectorAll("[data-expires]"), function(el){ el.textContent=countdown(el.getAttribute("data-expires")); });
    }, 1000);
    load();
    loopState();
  }
