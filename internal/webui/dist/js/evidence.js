  // ---------- Evidence ----------
  // A screenshot is fetched with the operator's token and shown from an
  // object URL: the API serves evidence only as a download, and the image is
  // never parsed or inserted as anything but an image.
  var shotURLs={};
  function shotURL(sha){
    if(!shotURLs[sha]) shotURLs[sha]=fetch("/api/evidence/"+encodeURIComponent(sha),{headers:headers()}).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      if(!r.ok) throw new Error("http "+r.status);
      return r.blob();
    }).then(function(b){ return URL.createObjectURL(b); }).catch(function(e){ delete shotURLs[sha]; throw e; });
    return shotURLs[sha];
  }
  // fillShots loads each screenshot under root.
  function fillShots(root){
    root.querySelectorAll("img[data-shot]").forEach(function(img){
      shotURL(img.getAttribute("data-shot")).then(function(u){ img.src=u; }, function(){ img.alt="the screenshot could not be loaded"; });
    });
  }
  function isShot(e){ return e.kind==="screenshot" || /^image\//.test(e.media_type||""); }
  function shotThumb(sha){ return '<img class="shot-thumb" data-shot="'+esc(sha)+'" alt="screenshot '+esc(String(sha).slice(0,12))+'" title="Full size">'; }
  function fmtBytes(n){
    if(n==null) return "—";
    if(n<1024) return n+" B";
    if(n<1048576) return (n/1024).toFixed(1)+" KiB";
    return (n/1048576).toFixed(1)+" MiB";
  }
  // wireShots opens a thumbnail at full size in full, and saves evidence on
  // a Download button.
  function wireShots(root, full){
    fillShots(root);
    root.querySelectorAll("img[data-shot]").forEach(function(img){
      img.onclick=function(){
        if(!full) return;
        var sha=img.getAttribute("data-shot");
        full.hidden=false;
        full.innerHTML='<div class="t-faint" style="padding:8px 16px">sha256 <span class="mono">'+esc(sha)+'</span>. A screenshot cannot be secret-masked: it shows whatever the page showed.</div>'+
          '<img class="shot-big" data-shot="'+esc(sha)+'" alt="screenshot">';
        fillShots(full);
      };
    });
    root.querySelectorAll("[data-download]").forEach(function(b){
      b.onclick=function(){
        download("/api/evidence/"+encodeURIComponent(b.getAttribute("data-download")), b.getAttribute("data-name"))
          .catch(function(err){ toast("Not downloaded", err.message||String(err), "crit"); });
      };
    });
  }
  // loadEngEvidence lists everything the engagement keeps as evidence: what
  // it is, what cites it, and for a screenshot a thumbnail.
  function loadEngEvidence(id){
    api("/api/engagements/"+id+"/evidence").then(function(r){
      var items=r.items||[], el=$("engEvidence"); if(!el) return;
      el.innerHTML=panel('Evidence','<span>'+items.length+'</span>',
        '<table><thead><tr><th></th><th>Kind</th><th>Type</th><th>Size</th><th>Cited by</th><th>When</th><th></th></tr></thead><tbody>'+
        (items.length?items.map(evidenceRow).join(""):'<tr><td colspan="7" class="empty">No evidence recorded yet.</td></tr>')+
        '</tbody></table><div id="engEvidenceFull" hidden></div>');
      wireShots(el, $("engEvidenceFull"));
    }).catch(function(){});
  }
  function evidenceRow(e){
    var by=e.ref_table==="vulnerabilities"?'<a data-go="/findings/'+esc(e.ref_id)+'">finding #'+esc(e.ref_id)+'</a>':esc(String(e.ref_table||"").replace(/_/g," ")+" #"+e.ref_id);
    var name=String(e.sha256).slice(0,12)+(e.media_type==="image/png"?".png":e.media_type==="image/jpeg"?".jpg":"");
    return '<tr><td>'+(isShot(e)?shotThumb(e.sha256):'')+'</td><td>'+esc(e.kind)+'</td><td class="t-dim mono">'+esc(e.media_type||"—")+'</td>'+
      '<td class="t-dim">'+esc(fmtBytes(e.bytes))+'</td><td>'+by+'</td><td class="t-faint">'+esc(fmtDate(e.created_at))+'</td>'+
      '<td><button class="btn" data-download="'+esc(e.sha256)+'" data-name="'+esc(name)+'">Download</button></td></tr>';
  }
  // loadFindingShots shows the screenshots a finding cites.
  function loadFindingShots(f){
    var el=$("fShots"); if(!el||!f.engagement_id) return;
    api("/api/engagements/"+f.engagement_id+"/evidence").then(function(r){
      var shots=(r.items||[]).filter(function(e){ return isShot(e) && e.ref_table==="vulnerabilities" && String(e.ref_id)===String(f.id); });
      if(!shots.length){ el.innerHTML=""; return; }
      el.innerHTML=panel('Screenshots','<span>'+shots.length+'</span>',
        '<div style="display:flex; gap:10px; flex-wrap:wrap; padding:12px 16px">'+shots.map(function(e){ return shotThumb(e.sha256); }).join("")+'</div>'+
        '<div id="fShotFull" hidden></div>');
      wireShots(el, $("fShotFull"));
    }).catch(function(){});
  }
