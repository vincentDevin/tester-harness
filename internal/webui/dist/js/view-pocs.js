  // ---------- PoC review ----------
  // A drafted proof-of-concept is reviewed here: the exact bytes are shown as
  // text (never executed, never inserted as markup) and approval is a signed
  // act over those bytes. Rejection needs no signature.
  function viewPocs(){
    setCrumb("<b>PoC review</b>"); loading();
    api("/api/pocs?limit=100").then(function(d){
      var items=d.items||d.pocs||[];
      view().innerHTML=panel('Proof-of-concept drafts','<span>'+items.length+'</span>',
        '<table><thead><tr><th>PoC</th><th>CVE</th><th>Language</th><th>Status</th><th>Engagement</th><th>Drafted</th></tr></thead><tbody>'+
        (items.length?items.map(function(p){
          return '<tr class="clk" data-go="/pocs/'+esc(p.id)+'"><td class="t-id">#'+esc(p.id)+'</td><td class="mono">'+esc(p.cve_id||"—")+'</td>'+
            '<td class="t-dim mono">'+esc(p.language||"")+'</td><td><span class="chip '+pocChip(p.status)+'">'+esc(p.status)+'</span></td>'+
            '<td class="t-dim mono">'+(p.engagement_id?'#'+esc(p.engagement_id):"—")+'</td><td class="t-faint">'+esc(fmtDate(p.created_at))+'</td></tr>';
        }).join(""):'<tr><td colspan="6" class="empty">No drafts. An agent drafts one with <span class="mono">draft_poc</span> and submits it with <span class="mono">submit_poc</span>.</td></tr>')+
        '</tbody></table>');
    }).catch(fail);
  }

  // pocSources renders the recorded source references as one line; each may be
  // a string or an object, and none is markup.
  function pocSources(p){
    var refs=p.source_refs||[];
    if(!refs.length) return "—";
    return refs.map(function(r){ return typeof r==="string"?r:(r&&(r.url||r.title||r.ref))||""; }).filter(Boolean).join(", ");
  }

  function pocChip(s){
    return {submitted:"warn", approved:"enabled", rejected:"deny", superseded:"planned", draft:"planned"}[s]||"";
  }

  function viewPoc(id){
    setCrumb('<a data-go="/pocs">PoC review</a> / <b>#'+esc(id)+'</b>'); loading();
    api("/api/pocs/"+id).then(function(p){
      var open=p.status==="submitted";
      view().innerHTML=
        panel('PoC #'+esc(p.id)+(p.cve_id?' — '+esc(p.cve_id):''),'<span class="chip '+pocChip(p.status)+'">'+esc(p.status)+'</span>',
          '<div class="kv">'+
          '<div class="k">CVE</div><div class="v mono">'+esc(p.cve_id||"—")+'</div>'+
          '<div class="k">Engagement</div><div class="v mono">'+(p.engagement_id?'<a data-go="/engagements/'+esc(p.engagement_id)+'">#'+esc(p.engagement_id)+'</a>':"—")+'</div>'+
          '<div class="k">Drafted by</div><div class="v">'+esc(p.drafted_by||"")+'</div>'+
          '<div class="k">Sources</div><div class="v t-dim">'+esc(pocSources(p))+'</div>'+
          '<div class="k">Body SHA-256</div><div class="v mono t-faint">'+esc(p.body_sha256||"")+'</div>'+
          (p.reviewed_by?'<div class="k">Reviewed by</div><div class="v">'+esc(p.reviewed_by)+' · '+esc(fmtDate(p.reviewed_at))+'</div>':'')+
          '</div>')+
        panel('Body','<span class="t-faint">shown as text; never executed here</span>',
          '<pre class="mono" style="white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px">'+esc(p.body||"")+'</pre>')+
        (open?
          panel('Approve (signed)','',
            '<div class="hint" style="padding:10px 16px">Approval signs the exact body shown above; the signed bytes become evidence.</div>'+
            '<div class="form" style="padding:0 16px 12px; align-items:flex-start">'+signForm("poc-"+p.id,"Approve (signed)","what you checked in the code")+'</div>')+
          panel('Reject','',
            '<div class="form" style="padding:10px 16px"><input class="f" id="pocBy" placeholder="your name" style="width:180px"/>'+
            '<button class="btn" id="pocReject">Reject</button></div>'):'');
      if(open){
        wireSignForm("poc-"+p.id, {
          prepare:"/api/pocs/"+p.id+"/approve/prepare",
          submit:"/api/pocs/"+p.id+"/approve",
          signedOnly:true,
          check:function(){ return true; },
          confirm:"Approve PoC #"+p.id+"? Your signature covers the exact body shown.",
          body:function(op,kid,att){ return {operator:op, key_id:kid, attestation:att}; },
          post:function(b){ return send("POST","/api/pocs/"+p.id+"/approve",{envelope:b.envelope}); },
          done:function(rec){ toast("PoC approved","#"+rec.id+" signed and kept as evidence","info"); router(); }
        });
        $("pocReject").onclick=function(){
          var by=$("pocBy").value.trim(); if(!by){ toast("Missing name","who is rejecting","med"); return; }
          send("POST","/api/pocs/"+p.id+"/reject",{reviewed_by:by}).then(function(){ toast("PoC rejected","recorded","info"); router(); },
            function(e){ toast("Not rejected",e.message,"crit"); });
        };
      }
    }).catch(fail);
  }
