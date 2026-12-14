  // ---------- rendered reports ----------
  // The engagement's report rendered for a profile, previewed as text (never
  // as markup), then copied or saved. Rendering is the operator's request; it
  // is never polled.
  var REPORT_PROFILES=[
    ["technical","technical: everything"],
    ["exec","exec: for decision makers"],
    ["detection","detection: coverage, verdicts, gaps and validation drift"],
    ["bounty","bounty: one finding as a submission"],
    ["disclosure","disclosure: an advisory"],
    ["ticket","ticket: one finding as a remediation ticket"]];

  // reportDocPanel offers the profiles; findings are the report's, for the
  // profiles that report one.
  function reportDocPanel(findings){
    var opts=REPORT_PROFILES.map(function(p){ return '<option value="'+p[0]+'">'+esc(p[1])+'</option>'; }).join("");
    var fopts=findings.map(function(f){ return '<option value="'+esc(f.id)+'">#'+esc(f.id)+' '+esc(f.title||"")+'</option>'; }).join("");
    return panel('Rendered report','<span class="meta">read from the record; only the narrative is drafted prose</span>',
      '<div class="form">'+
        '<label class="hint">profile <select class="f" id="rpProfile">'+opts+'</select></label>'+
        '<label class="hint">format <select class="f" id="rpFormat"><option value="markdown">markdown</option><option value="json">json</option></select></label>'+
        '<label class="hint" id="rpFindingWrap" hidden>finding <select class="f" id="rpFinding">'+fopts+'</select></label>'+
        '<input class="f" id="rpSeverity" hidden placeholder="rating in the program\'s rubric (optional)" style="width:240px"/>'+
        '<button class="btn" id="rpRender">Render</button>'+
        '<button class="btn" id="rpCopy" disabled>Copy</button>'+
        '<button class="btn" id="rpDownload" disabled>Download</button>'+
      '</div>'+
      '<div class="form" id="rpAdvisory" hidden style="flex-direction:column; align-items:stretch">'+
        '<label class="hint"><input type="checkbox" id="rpWithhold"/> withhold the proof of concept</label>'+
        '<input class="f" id="rpCredits" placeholder="credits (optional)"/>'+
        '<textarea class="f mono" id="rpTimeline" rows="3" spellcheck="false" placeholder="timeline, one event per line: 2026-03-16 Reported to the vendor"></textarea>'+
      '</div>'+
      '<pre id="rpDoc" class="mono" hidden style="white-space:pre-wrap; font-size:12px; margin:0; padding:12px 16px; border-top:1px solid var(--line-soft)"></pre>');
  }

  // reportQuery is the route's query for what the form asks for.
  function reportQuery(){
    var p=$("rpProfile").value, q=new URLSearchParams({profile:p, format:$("rpFormat").value});
    if(p==="bounty"||p==="ticket") q.set("finding_id",$("rpFinding").value);
    if(p==="bounty"&&$("rpSeverity").value.trim()) q.set("program_severity",$("rpSeverity").value.trim());
    if(p==="disclosure"){
      if($("rpWithhold").checked) q.set("withhold_poc","true");
      if($("rpCredits").value.trim()) q.set("credits",$("rpCredits").value.trim());
      $("rpTimeline").value.split("\n").forEach(function(l){ if(l.trim()) q.append("timeline",l.trim()); });
    }
    return q;
  }

  function wireReportDoc(id){
    var doc=$("rpDoc"), text="", name="";
    function shape(){
      var p=$("rpProfile").value, one=p==="bounty"||p==="ticket";
      $("rpFindingWrap").hidden=!one; $("rpSeverity").hidden=p!=="bounty"; $("rpAdvisory").hidden=p!=="disclosure";
      $("rpRender").disabled=one&&!$("rpFinding").options.length;
    }
    function show(t, ok){
      text=ok?t:""; doc.textContent=t; doc.hidden=false; doc.style.color=ok?"":"var(--danger)";
      $("rpCopy").disabled=$("rpDownload").disabled=!ok;
    }
    $("rpProfile").onchange=shape; shape();
    $("rpRender").onclick=function(){
      var q=reportQuery(), fmt=q.get("format");
      $("rpRender").disabled=true;
      fetch("/api/engagements/"+encodeURIComponent(id)+"/report?"+q, {headers:headers()}).then(function(r){
        if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
        if(!r.ok) return r.json().catch(function(){ return {}; }).then(function(j){ throw new Error(j.error||("http "+r.status)); });
        return r.text();
      }).then(function(t){
        name="engagement-"+id+"-"+q.get("profile")+(q.has("finding_id")?"-finding-"+q.get("finding_id"):"")+(fmt==="json"?".json":".md");
        show(fmt==="json"?JSON.stringify(JSON.parse(t),null,2):t, true);
      }).catch(function(e){ show("Not rendered: "+(e.message||String(e)), false); }).then(shape);
    };
    $("rpCopy").onclick=function(){
      navigator.clipboard.writeText(text).then(function(){ toast("Copied", name, "info"); },
        function(e){ toast("Copy failed", e.message||String(e), "crit"); });
    };
    $("rpDownload").onclick=function(){
      var u=URL.createObjectURL(new Blob([text],{type:name.slice(-5)===".json"?"application/json":"text/markdown"})), a=document.createElement("a");
      a.href=u; a.download=name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function(){ URL.revokeObjectURL(u); }, 1000);
    };
  }

