  // ---------- RoE clause editors ----------
  // The draft's JSON stays the one source of truth: each editor reads its
  // clause from the document and writes it back, and editing the JSON redraws
  // them. As the scope changes, the server says whether it fits the client
  // authorization, as signing will check.
  var CRITICALITY = ["crown_jewel", "high", "normal", "low"];
  var DATA_CLASSES = ["regulated", "pii", "phi", "pci", "credentials", "internal", "public"];
  // The dangerous tool classes a signed RoE may opt into; signing refuses any other.
  var DANGEROUS_CLASSES = [
    ["resource_exhaustion", "resource exhaustion: h2-resilience's bounded rapid-reset, CONTINUATION and HPACK probes"],
    ["request_smuggling", "request smuggling: h2-smuggle's HTTP/2 downgrade and desync probes"]];
  var CLAUSES = {
    assets: { label:"Asset classes", hint:"what each target is worth: findings on a crown jewel decide higher", blank:{ match:{}, criticality:"normal" },
      cols:[{ key:"match", label:"Targets", type:"targets" }, { key:"criticality", label:"Criticality", type:"select", options:CRITICALITY },
        { key:"data_classes", label:"Data", type:"multi", options:DATA_CLASSES }, { key:"availability_sensitive", label:"Availability-sensitive", type:"checkbox" },
        { key:"note", label:"Note", width:160 }] },
    campaign: { label:"Campaign", hint:"the ATT&CK techniques this engagement plans to exercise", blank:{ technique:"" },
      cols:[{ key:"technique", label:"Technique", width:110 }, { key:"rationale", label:"Rationale", width:320 }] },
    exploits: { label:"Exploit plan", hint:"catalogue modules run_exploit may use, with attempt caps; anything else is a deviation", blank:{ technique:"" },
      cols:[{ key:"technique", label:"Module", width:260 }, { key:"max_attempts", label:"Max attempts", type:"number" }, { key:"rationale", label:"Rationale", width:200 }] }
  };

  // Targets are typed as one list; each entry is a CIDR (a bare address gets
  // its host mask), a URL glob, or a hostname.
  function targetsText(t){ t=t||{}; return [].concat(t.cidrs||[], t.hostnames||[], t.url_globs||[]).join(", "); }
  function parseTargets(s){
    var t={};
    s.split(/[\s,]+/).filter(Boolean).forEach(function(x){
      var k="hostnames";
      if(x.indexOf("://")>=0) k="url_globs";
      else if(/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(x)){ k="cidrs"; if(x.indexOf("/")<0) x+="/32"; }
      else if(x.indexOf(":")>=0){ k="cidrs"; if(x.indexOf("/")<0) x+="/128"; }
      (t[k]=t[k]||[]).push(x);
    });
    return t;
  }
  function cellHTML(c, v){
    switch(c.type){
      case "select": return '<select class="f" data-k="'+c.key+'">'+c.options.map(function(o){ return '<option'+(o===v?' selected':'')+'>'+esc(o)+'</option>'; }).join("")+'</select>';
      case "checkbox": return '<input type="checkbox" data-k="'+c.key+'"'+(v?' checked':'')+'/>';
      case "number": return '<input class="f" type="number" min="1" data-k="'+c.key+'" value="'+(v==null?"":esc(v))+'" placeholder="no cap" style="width:90px"/>';
      case "targets": return '<input class="f mono" data-k="'+c.key+'" value="'+esc(targetsText(v))+'" placeholder="192.0.2.10, db.example.com" style="width:230px"/>';
      case "multi": return '<input class="f" data-k="'+c.key+'" value="'+esc((v||[]).join(", "))+'" placeholder="'+esc(c.options.join(", "))+'" style="width:170px"/>';
      default: return '<input class="f" data-k="'+c.key+'" value="'+esc(v||"")+'" style="width:'+(c.width||160)+'px"/>';
    }
  }
  function readRow(tr, cols){
    var o={};
    cols.forEach(function(c){
      var el=tr.querySelector('[data-k="'+c.key+'"]'); if(!el) return;
      if(c.type==="checkbox"){ if(el.checked) o[c.key]=true; return; }
      var v=el.value.trim(); if(v==="") return;
      if(c.type==="number") o[c.key]=parseInt(v, 10);
      else if(c.type==="targets") o[c.key]=parseTargets(v);
      else if(c.type==="multi") o[c.key]=v.split(/[\s,]+/).filter(Boolean);
      else o[c.key]=v;
    });
    return o;
  }
  function rowsHTML(name, items, cols){
    return '<table class="clause" data-clause="'+name+'"><thead><tr>'+cols.map(function(c){ return '<th>'+esc(c.label)+'</th>'; }).join("")+'<th></th></tr></thead><tbody>'+
      items.map(function(it, i){
        return '<tr data-row="'+i+'">'+cols.map(function(c){ return '<td>'+cellHTML(c, it[c.key])+'</td>'; }).join("")+
          '<td><button class="btn" data-remove="'+name+'" data-i="'+i+'">Remove</button></td></tr>';
      }).join("")+'</tbody></table><div class="form"><button class="btn" data-add="'+name+'">Add</button></div>';
  }
  function choiceHTML(key, v, options, label){
    return '<label class="hint">'+esc(label)+' <select class="f" data-k="'+key+'">'+options.map(function(o){
      return '<option value="'+esc(o[0])+'"'+((v||"")===o[0]?' selected':'')+'>'+esc(o[1])+'</option>';
    }).join("")+'</select></label>';
  }
  function deviationEditor(d){
    d=d||{};
    var ad=[["", "ask (default)"], ["ask", "ask"], ["deny", "deny"]];
    return '<div class="form" data-obj="deviation">'+choiceHTML("tools", d.tools, ad, "unplanned tool calls")+choiceHTML("exploits", d.exploits, ad, "off-plan exploits")+
      '<label class="hint">at most <input class="f" type="number" min="1" data-k="max_approved" value="'+(d.max_approved||"")+'" placeholder="no cap" style="width:90px"/> approved</label></div>';
  }
  function approvalsEditor(a){
    a=a||{};
    return '<div class="form" data-obj="approvals">'+
      '<label class="hint"><input type="checkbox" data-k="separation_of_duties"'+(a.separation_of_duties?' checked':'')+'/> separation of duties (signed decisions, not by the RoE signer)</label>'+
      '<label class="hint">quorum <input class="f" type="number" min="1" max="3" data-k="quorum" value="'+(a.quorum||"")+'" placeholder="1" style="width:70px"/></label>'+
      choiceHTML("applies_to", a.applies_to, [["", "high-risk actions (default)"], ["high_risk", "high-risk actions"], ["all", "every held action"]], "applies to")+'</div>';
  }
  function evidenceEditor(v){
    v=v||{};
    return '<div class="form" data-obj="evidence">'+
      '<label class="hint"><input type="checkbox" data-k="http_capture"'+(v.http_capture?' checked':'')+'/> capture HTTP exchanges: full requests and responses, masked and capped (needs the egress gateway)</label>'+
      '<label class="hint"><input type="checkbox" data-k="screenshots"'+(v.screenshots?' checked':'')+'/> screenshots of the web targets in scope</label></div>';
  }
  function dangerousEditor(list){
    list=list||[];
    var known=DANGEROUS_CLASSES.map(function(c){ return c[0]; });
    var unknown=list.filter(function(c){ return known.indexOf(c)<0; });
    return '<div class="form" data-list="permitted_dangerous_classes" style="flex-direction:column; align-items:flex-start">'+
      DANGEROUS_CLASSES.map(function(c){ return '<label class="hint"><input type="checkbox" data-class="'+esc(c[0])+'"'+(list.indexOf(c[0])>=0?' checked':'')+'/> '+esc(c[1])+'</label>'; }).join("")+
      (unknown.length?'<span class="chip broken">unknown: '+esc(unknown.join(", "))+'</span> <span class="hint">signing will refuse these; remove them from the document</span>':'')+
      '</div>';
  }
  // The overtness dial: a named mode over composable toggles, plus the covert
  // clause a below-baseline result needs. The server re-checks all of it on
  // sign-off; this editor shows the operator what will be asked.
  var OVERTNESS_MODES=[["","deconflicted (default)"],["deconflicted","deconflicted"],["stealth","stealth (below baseline)"],["loud","loud"]];
  function triSelect(key, label, v){
    return '<label class="hint">'+esc(label)+' <select class="f" data-k="'+key+'">'+
      '<option value=""'+(v===undefined?' selected':'')+'>preset</option>'+
      '<option value="true"'+(v===true?' selected':'')+'>on</option>'+
      '<option value="false"'+(v===false?' selected':'')+'>off</option></select></label>';
  }
  function overtnessEditor(o){
    o=o||{}; var t=o.toggles||{}, c=o.covert||{};
    function choice(key, label, v, opts){
      return '<label class="hint">'+esc(label)+' <select class="f" data-k="'+key+'">'+opts.map(function(x){
        return '<option value="'+esc(x[0])+'"'+((v||"")===x[0]?' selected':'')+'>'+esc(x[1])+'</option>';
      }).join("")+'</select></label>';
    }
    return '<div class="form" data-obj="overtness" style="flex-direction:column; align-items:flex-start">'+
      choice("mode", "mode", o.mode, OVERTNESS_MODES)+
      '<div class="form" style="flex-wrap:wrap; padding:0">'+
      triSelect("deconfliction_markers", "deconfliction markers", t.deconfliction_markers)+
      choice("fingerprint", "fingerprint", t.fingerprint, [["","preset"],["fixed","fixed"],["randomized","randomized"]])+
      choice("pacing", "pacing", t.pacing, [["","preset"],["fast","fast"],["normal","normal"],["slow","slow"]])+
      triSelect("target_verifiable_beacon", "target-verifiable beacon", t.target_verifiable_beacon)+
      triSelect("self_signature_emission", "self-signature emission", t.self_signature_emission)+'</div>'+
      '<div class="form" style="flex-wrap:wrap; padding:0">'+
      '<label class="hint">covert authorizer <input class="f" data-k="covert_authorizer" value="'+esc(c.client_authorizer||"")+'" placeholder="who authorized going quieter client-side" style="width:260px"/></label>'+
      '<label class="hint">reference <input class="f" data-k="covert_reference" value="'+esc(c.reference||"")+'" placeholder="approval or ticket" style="width:180px"/></label>'+
      '<label class="hint">rationale <input class="f" data-k="covert_rationale" value="'+esc(c.rationale||"")+'" placeholder="why" style="width:260px"/></label></div>'+
      '<div class="hint" data-overtness-warn hidden style="color:var(--warn,#c90)">below the deconflicted baseline: signing needs a covert clause naming the client-side authorizer</div></div>';
  }
  function overtnessBelow(o){
    o=o||{}; var t=o.toggles||{};
    var markers=t.deconfliction_markers===undefined?true:t.deconfliction_markers;
    var fingerprint=t.fingerprint||"fixed", pacing=t.pacing||"normal";
    return (o.mode||"deconflicted")==="stealth" || markers!==true || fingerprint!=="fixed" || pacing==="slow";
  }
  function readOvertness(box){
    var val=function(k){ var el=box.querySelector('[data-k="'+k+'"]'); return el?el.value.trim():""; };
    var pol={}, toggles={};
    var mode=val("mode"); if(mode) pol.mode=mode;
    ["deconfliction_markers","target_verifiable_beacon","self_signature_emission"].forEach(function(k){
      var v=val(k); if(v) toggles[k]=v==="true";
    });
    ["fingerprint","pacing"].forEach(function(k){ var v=val(k); if(v) toggles[k]=v; });
    if(Object.keys(toggles).length) pol.toggles=toggles;
    var authorizer=val("covert_authorizer");
    if(authorizer){
      var covert={client_authorizer:authorizer};
      if(val("covert_reference")) covert.reference=val("covert_reference");
      if(val("covert_rationale")) covert.rationale=val("covert_rationale");
      pol.covert=covert;
    }
    return pol;
  }
  function readObj(box){
    var o={};
    Array.prototype.forEach.call(box.querySelectorAll("[data-k]"), function(el){
      var k=el.getAttribute("data-k");
      if(el.type==="checkbox"){ if(el.checked) o[k]=true; return; }
      var v=el.value.trim(); if(v==="") return;
      o[k]=el.type==="number"?parseInt(v, 10):v;
    });
    return o;
  }

  // wireClauseEditors binds the editors of the draft form of engagement id.
  function wireClauseEditors(id){
    var box=$("roeClauses"), raw=$("roeDoc"), fitTimer=null, rawTimer=null;
    if(!box || !raw) return;
    function doc(){ try { var d=JSON.parse(raw.value); return d && typeof d==="object" ? d : null; } catch(e){ return null; } }
    function write(d){ raw.value=JSON.stringify(d, null, 2); fit(); }
    function render(){
      var d=doc(), open={};
      Array.prototype.forEach.call(box.querySelectorAll("details[open]"), function(el){ open[el.getAttribute("data-sec")]=true; });
      if(!d){ box.innerHTML='<div class="hint">The document below is not valid JSON; fix it to edit its clauses here.</div>'; return; }
      function sec(k, title, hint, body){
        return '<details class="clause-sec" data-sec="'+k+'"'+(open[k]?' open':'')+'><summary><b>'+esc(title)+'</b> <span class="t-dim">'+esc(hint)+'</span></summary>'+body+'</details>';
      }
      box.innerHTML=Object.keys(CLAUSES).map(function(k){ var c=CLAUSES[k]; return sec(k, c.label+(d[k]&&d[k].length?' ('+d[k].length+')':''), c.hint, rowsHTML(k, d[k]||[], c.cols)); }).join("")+
        sec("deviation", "Deviations", "what may be approved that the RoE did not anticipate", deviationEditor(d.deviation))+
        sec("approvals", "Approvals", "who must decide held actions", approvalsEditor(d.approvals))+
        sec("evidence", "Evidence", "what is recorded beyond tool output: client data, so it is signed", evidenceEditor(d.evidence))+
        sec("permitted_dangerous_classes", "Dangerous classes"+(d.permitted_dangerous_classes&&d.permitted_dangerous_classes.length?' ('+d.permitted_dangerous_classes.length+')':''),
          "explicit opt-ins for tools that stress or desync a target; none is permitted unless ticked", dangerousEditor(d.permitted_dangerous_classes))+
        sec("overtness", "Overtness", "how the engagement appears to the target; quieter than deconflicted needs the covert clause", overtnessEditor(d.overtness));
    }
    function fit(){
      clearTimeout(fitTimer);
      fitTimer=setTimeout(function(){
        var d=doc(), el=$("roeFit");
        if(!el) return;
        if(!d){ el.innerHTML=""; return; }
        probe("/api/engagements/"+encodeURIComponent(id)+"/roe/fit", { scope:d.scope||null }).then(function(f){
          if(!$("roeFit")) return;
          el.innerHTML=!f.machine_checked
            ? '<span class="chip planned">scope not machine-checked</span> '+esc(f.authorization_id?"authorization #"+f.authorization_id+" has no structured scope":"no client authorization is attached")
            : f.within_authorization
              ? '<span class="chip enabled">scope inside authorization #'+esc(f.authorization_id)+'</span>'
              : '<span class="chip broken">scope outside the authorization</span> '+esc(f.outside)+'. Signing will refuse it.';
        }, function(e){ if($("roeFit")) el.innerHTML='<span class="chip failed">scope</span> '+esc(e.message); });
      }, 300);
    }
    box.addEventListener("change", function(e){
      var d=doc(); if(!d) return;
      var table=e.target.closest("table[data-clause]"), obj=e.target.closest("[data-obj]"), list=e.target.closest("[data-list]");
      if(list){
        var picked=Array.prototype.filter.call(list.querySelectorAll("[data-class]"), function(el){ return el.checked; }).map(function(el){ return el.getAttribute("data-class"); });
        var keep=(d.permitted_dangerous_classes||[]).filter(function(c){ return !DANGEROUS_CLASSES.some(function(k){ return k[0]===c; }); });
        var all=keep.concat(picked);
        if(all.length) d.permitted_dangerous_classes=all; else delete d.permitted_dangerous_classes;
      } else if(table){
        var k=table.getAttribute("data-clause"), cols=CLAUSES[k].cols;
        var rows=Array.prototype.map.call(table.querySelectorAll("tbody tr"), function(tr){ return readRow(tr, cols); });
        if(rows.length) d[k]=rows; else delete d[k];
      } else if(obj){
        var name=obj.getAttribute("data-obj");
        if(name==="overtness"){
          var pol=readOvertness(obj);
          if(Object.keys(pol).length) d.overtness=pol; else delete d.overtness;
          var warn=obj.querySelector("[data-overtness-warn]");
          if(warn) warn.hidden=!(overtnessBelow(pol) && !(pol.covert&&pol.covert.client_authorizer));
        } else {
          var o=readObj(obj);
          var noop=name==="approvals" && !o.separation_of_duties && (o.quorum||1)<=1;
          if(Object.keys(o).length && !noop) d[name]=o; else delete d[name];
        }
      } else return;
      write(d);
    });
    box.addEventListener("click", function(e){
      var b=e.target.closest("button[data-add],button[data-remove]"); if(!b) return;
      var d=doc(); if(!d) return;
      var k=b.getAttribute("data-add")||b.getAttribute("data-remove");
      d[k]=d[k]||[];
      if(b.hasAttribute("data-add")) d[k].push(JSON.parse(JSON.stringify(CLAUSES[k].blank)));
      else d[k].splice(parseInt(b.getAttribute("data-i"), 10), 1);
      if(!d[k].length) delete d[k];
      write(d); render();
    });
    raw.addEventListener("input", function(){ clearTimeout(rawTimer); rawTimer=setTimeout(function(){ render(); fit(); }, 300); });
    render(); fit();
  }
