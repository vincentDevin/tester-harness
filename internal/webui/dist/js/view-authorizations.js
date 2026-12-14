  // ---------- Authorizations (signed client authorizations) ----------
  function authStatus(a){ return a.in_force?'<span class="chip enabled">in force</span>':'<span class="chip failed" title="'+esc(a.not_in_force_reason||"")+'">not in force</span>'; }
  function authWindow(a){ return esc(a.valid_from?fmtDate(a.valid_from):"any time")+' → '+esc(a.valid_until?fmtDate(a.valid_until):"open-ended"); }
  // authScope summarises the machine-checked scope, or says there is none.
  function authScope(a){
    if(!a.scope) return '<span class="chip planned" title="engagements under it are checked against the summary by a person, not by the harness">not machine-checked</span>';
    var sc=a.scope, n=function(k){ return (sc[k]||[]).length; };
    var parts=[["cidrs","CIDR"],["hostnames","host"],["url_globs","URL"]].filter(function(p){ return n(p[0]); })
      .map(function(p){ return n(p[0])+" "+p[1]+(n(p[0])===1?"":"s"); });
    return '<span class="chip enabled">machine-checked</span> <span class="t-dim">'+esc(parts.join(", ")||"empty")+'</span>';
  }
  function sha256Hex(file){ return file.arrayBuffer().then(function(b){ return crypto.subtle.digest("SHA-256", b); }).then(hex); }
  function authProgram(a){
    if(!a.program) return '';
    var un=(a.program.unsupported||[]).length;
    return '<div><span class="chip">bounty program</span> <span class="t-dim">'+esc(a.program.format)+(un?' · '+un+' asset'+(un===1?'':'s')+' not enforced':'')+'</span></div>';
  }
  // programHTML shows what reading a program file found: what the harness
  // enforces, what it cannot, and the program's terms.
  function programHTML(p, fmt){
    function list(xs){ return xs&&xs.length?esc(xs.join(", ")):'<span class="t-faint">none</span>'; }
    var un=p.unsupported||[];
    return '<div class="kv">'+
      '<div class="k">Program</div><div class="v">'+esc(p.name||"not named by the file: the client names it")+(p.platform?' · '+esc(p.platform):'')+'</div>'+
      '<div class="k">Assets</div><div class="v">'+(p.in_scope||[]).length+' in scope, '+(p.out_of_scope||[]).length+' out of scope: the scope below is what the harness enforces</div>'+
      '<div class="k">Not enforced</div><div class="v">'+(un.length?un.map(function(u){
        return '<div><span class="chip'+(u.in_scope?' planned':'')+'">'+(u.in_scope?'in scope':'out of scope')+'</span> <span class="mono">'+esc(u.asset.value)+'</span> <span class="t-faint">'+esc(u.reason)+'</span></div>';
      }).join(""):'<span class="t-faint">none</span>')+'</div>'+
      '<div class="k">Excluded classes</div><div class="v">'+list(p.excluded_vulnerability_types)+'</div>'+
      '<div class="k">Prohibited</div><div class="v">'+list(p.prohibited)+'</div>'+
    '</div>'+
    (fmt==="neutral"?'':'<div class="form"><span class="hint">This export carries the scope only. To hold the program\'s terms too (excluded classes, prohibited testing, rules, rubric), save it as a neutral file, add them from the program\'s policy page, then read and record that file instead.</span>'+
      '<button class="btn" id="azProgNeutral">Save as neutral file</button></div>');
  }
  // neutralFile is a program as the neutral format, its terms ready to fill.
  function neutralFile(p, client){
    var out={};
    ["name","platform","url","in_scope","out_of_scope","excluded_vulnerability_types","prohibited","rules","rubric"].forEach(function(k){ if(p[k]!==undefined) out[k]=p[k]; });
    out.name=out.name||client;
    ["excluded_vulnerability_types","prohibited","rules"].forEach(function(k){ out[k]=out[k]||[]; });
    out.rubric=out.rubric||{};
    return JSON.stringify({ format:"tester-harness-program", version:1, program:out }, null, 2)+"\n";
  }

  function viewAuthorizations(){
    setCrumb("<b>Authorizations</b>");
    view().innerHTML=
      panel('Record a client authorization','<span class="meta">signing attests that the client signed this document</span>',
        '<div class="form">'+
          '<input class="f" id="azDoc" type="file" style="width:250px"/>'+
          '<input class="f" id="azTitle" placeholder="title — e.g. Q1 external test" style="width:220px"/>'+
          '<input class="f" id="azClient" placeholder="client name" style="width:180px"/>'+
          '<label class="hint">valid from <input class="f" id="azFrom" type="date"/></label>'+
          '<label class="hint">valid until <input class="f" id="azUntil" type="date"/></label>'+
        '</div><div class="form">'+
          '<label class="hint">bug-bounty program <select class="f" id="azProgFmt"><option value="">not a program</option>'+
            '<option value="neutral">neutral JSON</option><option value="hackerone-csv">HackerOne CSV export</option>'+
            '<option value="burp-suite">Burp Suite scope JSON</option></select></label>'+
          '<button class="btn" id="azProgRead" hidden>Read program</button>'+
        '</div><div id="azProg"></div><div class="form" style="flex-direction:column; align-items:stretch">'+
          '<input class="f" id="azScope" placeholder="scope summary, as written in the document"/>'+
          '<textarea class="f mono" id="azScopeJSON" rows="3" spellcheck="false" placeholder=\'scope the harness checks (optional): {"cidrs":["192.0.2.0/24"],"hostnames":["app.example.com"]}\'></textarea>'+
        '</div>'+signForm("authz", "Record", "attestation: how you verified the client's signature"))+
      '<div id="azTable">'+panel('Authorizations','','<div class="empty">Loading…</div>')+'</div>';

    // prog is the program read from the chosen file; its mapped scope is the
    // one recorded, so the scope box is read-only while it is loaded.
    var prog=null;
    function clearProgram(){
      if(prog) $("azScopeJSON").value="";
      prog=null; $("azProg").innerHTML=""; $("azScopeJSON").readOnly=false;
      $("azProgRead").hidden=!$("azProgFmt").value;
    }
    $("azDoc").addEventListener("change", clearProgram);
    $("azProgFmt").addEventListener("change", clearProgram);
    $("azProgRead").onclick=function(){
      var f=$("azDoc").files[0], fmt=$("azProgFmt").value;
      if(!f){ $("azDoc").focus(); toast("Missing file","choose the program file first","med"); return; }
      var fd=new FormData(); fd.append("document", f); fd.append("format", fmt);
      sendForm("/api/authorizations/program/parse", fd).then(function(r){
        clearProgram();
        var p=r.program; prog={ format:fmt, program:p };
        $("azScopeJSON").value=JSON.stringify(r.scope, null, 2); $("azScopeJSON").readOnly=true;
        if(!$("azClient").value.trim() && p.name) $("azClient").value=p.name;
        if(!$("azTitle").value.trim()) $("azTitle").value=(p.name||"Bug-bounty")+" program";
        if(!$("azScope").value.trim()) $("azScope").value="the program's published scope";
        $("azProg").innerHTML=programHTML(p, fmt);
      }).catch(function(e){ clearProgram(); toast("Not read as a program", e.message||String(e), "crit"); });
    };
    $("azProg").addEventListener("click", function(e){
      if(!prog || !(e.target.closest&&e.target.closest("#azProgNeutral"))) return;
      var u=URL.createObjectURL(new Blob([neutralFile(prog.program, $("azClient").value.trim())], { type:"application/json" })), a=document.createElement("a");
      a.href=u; a.download=(prog.program.name||$("azClient").value.trim()||"program").replace(/[^A-Za-z0-9._-]+/g,"-")+".program.json";
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){ URL.revokeObjectURL(u); }, 0);
    });

    function fields(){
      var fd=new FormData();
      fd.append("document", $("azDoc").files[0]);
      if(prog) fd.append("program_format", prog.format);
      [["title","azTitle"],["client_name","azClient"],["valid_from","azFrom"],["valid_until","azUntil"],["scope_summary","azScope"],["scope","azScopeJSON"]].forEach(function(p){
        var v=$(p[1]).value.trim(); if(v) fd.append(p[0], v);
      });
      return fd;
    }
    function scope(){ var v=$("azScopeJSON").value.trim(); return v?JSON.parse(v):null; }
    wireSignForm("authz", {
      prepare:"/api/authorizations/prepare",
      check:function(){
        var need=[[!$("azDoc").files[0],"azDoc"],[!$("azTitle").value.trim(),"azTitle"],[!$("azClient").value.trim(),"azClient"]];
        for(var i=0;i<need.length;i++){ if(need[i][0]){ $(need[i][1]).focus(); toast("Missing field","the document, title and client are required","med"); return false; } }
        try { scope(); } catch(e){ $("azScopeJSON").focus(); toast("Scope is not JSON", e.message, "med"); return false; }
        return true;
      },
      confirm:"Record this authorization? You attest that the client signed the uploaded document.",
      body:function(op, kid, att){
        return sha256Hex($("azDoc").files[0]).then(function(sum){
          return { operator:op, key_id:kid, attestation:att, document_sha256:sum, client_name:$("azClient").value.trim(),
            valid_from:$("azFrom").value, valid_until:$("azUntil").value, scope:scope() };
        });
      },
      attest:function(by, att){ return { attested_by:by, attestation:att }; },
      post:function(b){
        var fd=fields();
        if(b.envelope) fd.append("envelope", JSON.stringify(b.envelope));
        else { fd.append("attested_by", b.attested_by); fd.append("attestation", b.attestation); }
        return sendForm("/api/authorizations", fd).catch(function(e){ if(e.status===409) e.message="already recorded: "+e.message; throw e; });
      },
      done:function(a){
        toast("Authorization recorded","#"+a.id+" · "+(a.client_name||"")+" · "+(a.assurance||""),"info");
        ["azDoc","azTitle","azClient","azFrom","azUntil","azScope","azScopeJSON","azProgFmt"].forEach(function(id){ $(id).value=""; });
        clearProgram(); loadAuths();
      }
    });

    function loadAuths(){
      api("/api/authorizations").then(function(d){
        var items=d.items||[];
        $("azTable").innerHTML=panel('Authorizations','<span>'+items.length+'</span>',
          '<table><thead><tr><th>ID</th><th>Title</th><th>Client</th><th>Valid</th><th>Scope</th><th>Signed or attested</th><th>Status</th><th></th></tr></thead><tbody>'+
          (items.length?items.map(function(a){
            return '<tr><td class="t-id">#'+esc(a.id)+'</td><td>'+esc(a.title)+(a.scope_summary?'<div class="t-faint">'+esc(a.scope_summary)+'</div>':'')+authProgram(a)+'</td><td>'+esc(a.client_name)+'</td>'+
              '<td class="t-dim">'+authWindow(a)+'</td><td>'+authScope(a)+
                (a.scope?'':' <button class="btn" data-addscope="'+esc(a.id)+'">Add scope</button>')+'</td>'+
              '<td><span class="t-dim">'+esc(a.attested_by)+'</span><div>'+assuranceHTML(a)+'</div></td>'+
              '<td>'+authStatus(a)+(a.in_force?'':'<div class="t-faint">'+esc(a.not_in_force_reason)+'</div>')+'</td>'+
              '<td><button class="btn" data-authdoc="'+esc(a.id)+'">Document</button></td></tr>'+
              (a.scope?'':scopeFormRow(a));
          }).join(""):'<tr><td colspan="8" class="empty">No authorizations recorded. Record the client\'s signed authorization above, then attach it to an engagement.</td></tr>')+
          '</tbody></table>');
        items.forEach(function(a){ if(!a.scope) wireScopeForm(a); });
      }).catch(fail);
    }
    // A record made before scopes were structured can take one later, signed
    // or attested as the record was; from then on the harness checks it.
    function scopeFormRow(a){
      return '<tr data-scopeform="'+esc(a.id)+'" hidden><td colspan="8"><div class="form" style="flex-direction:column; align-items:stretch">'+
        '<div class="hint">The targets authorization #'+esc(a.id)+' covers, as its document states them'+(a.scope_summary?' ("'+esc(a.scope_summary)+'")':'')+'.</div>'+
        '<textarea class="f mono" data-scope-json="'+esc(a.id)+'" rows="3" spellcheck="false" placeholder=\'{"cidrs":["192.0.2.0/24"],"hostnames":["app.example.com"]}\'></textarea></div>'+
        signForm("authz-scope-"+a.id, "Record scope", "attestation: where in the document this scope is stated")+'</td></tr>';
    }
    function wireScopeForm(a){
      function scope(){ return JSON.parse(document.querySelector('[data-scope-json="'+a.id+'"]').value); }
      var url="/api/authorizations/"+encodeURIComponent(a.id)+"/scope";
      wireSignForm("authz-scope-"+a.id, {
        prepare:url+"/prepare",
        check:function(){
          try { scope(); return true; } catch(e){ toast("Scope is not JSON", e.message, "med"); return false; }
        },
        confirm:"Record this scope on authorization #"+a.id+"? Engagements under it are then held to it.",
        body:function(op, kid, att){ return { operator:op, key_id:kid, attestation:att, scope:scope() }; },
        attest:function(by){ return { attested_by:by }; },
        post:function(b){
          var body={ scope:scope() };
          if(b.envelope) body.envelope=b.envelope; else body.attested_by=b.attested_by;
          return send("PUT", url, body);
        },
        done:function(){ toast("Scope recorded","authorization #"+a.id+" is machine-checked now","info"); loadAuths(); }
      });
    }
    $("azTable").addEventListener("click", function(e){
      var b=e.target.closest&&e.target.closest("[data-addscope]"); if(!b) return;
      var row=document.querySelector('[data-scopeform="'+b.getAttribute("data-addscope")+'"]'); if(row) row.hidden=!row.hidden;
    });
    loadAuths();
  }
