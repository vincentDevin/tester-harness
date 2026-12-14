  // ---------- Intercept rules ----------
  var RULE_HINT={ tool:"tool or program glob, e.g. nmap or msf*", argv:'leading words as JSON, e.g. ["git","push"]', regex:"RE2 regex searched in each command, e.g. --os-shell\\b" };
  function viewRules(){
    setCrumb("<b>Rules</b>");
    var editing=null, rules=[];
    view().innerHTML=
      '<div id="irState"></div>'+
      panel('<span id="irFormTitle">Add rule</span>','<span class="meta">the first matching rule by priority decides each command (lower first); across a command line deny beats ask beats allow</span>',
        '<div class="form">'+
          '<input class="f" id="irName" placeholder="name" style="width:190px"/>'+
          '<select id="irAction"><option value="deny">deny</option><option value="ask">ask</option><option value="allow">allow</option></select>'+
          '<select id="irType"><option value="argv">argv</option><option value="tool">tool</option><option value="regex">regex</option></select>'+
          '<input class="f mono" id="irPattern" style="width:280px"/>'+
          '<input class="f" id="irPrio" type="number" min="0" max="1000000" value="100" title="priority: lower is evaluated first" style="width:90px"/>'+
          '<input class="f" id="irEng" type="number" min="1" placeholder="all engagements" title="engagement id; empty applies to every engagement" style="width:140px"/>'+
          '<input class="f" id="irReason" placeholder="reason shown to the agent" style="width:260px"/>'+
          '<label class="hint"><input type="checkbox" id="irEn" checked/> enabled</label>'+
          '<button class="btn go" id="irSave">Add</button> <button class="btn" id="irCancel" style="display:none">Cancel</button>'+
        '</div>')+
      panel('Test a command','<span class="meta">what the rules decide; the gate also checks scope, time window and rate limits</span>',
        '<div class="form">'+
          '<input class="f mono" id="irLine" placeholder="command line, e.g. bash -c &quot;rm -rf /&quot;" style="width:420px"/>'+
          '<input class="f" id="irTestEng" type="number" min="1" placeholder="engagement (optional)" style="width:170px"/>'+
          '<button class="btn" id="irTest">Test</button>'+
        '</div><div id="irResult"></div>')+
      '<div id="irTable">'+panel('Rules','','<div class="empty">Loading…</div>')+'</div>';

    $("irType").onchange=function(){ $("irPattern").placeholder=RULE_HINT[this.value]||""; };
    $("irType").onchange();
    function resetForm(){
      editing=null; $("irFormTitle").textContent="Add rule"; $("irSave").textContent="Add"; $("irCancel").style.display="none";
      ["irName","irPattern","irEng","irReason"].forEach(function(id){ $(id).value=""; });
      $("irPrio").value="100"; $("irAction").value="deny"; $("irType").value="argv"; $("irEn").checked=true; $("irType").onchange();
    }
    function ruleBody(r, enabled){
      var b={ name:r.name, action:r.action, match_type:r.match_type, pattern:r.pattern, reason:r.reason||"", enabled:enabled, priority:r.priority };
      if(r.engagement_id) b.engagement_id=r.engagement_id;
      return b;
    }
    $("irCancel").onclick=resetForm;
    $("irSave").onclick=function(){
      var prio=$("irPrio").value.trim(), eng=$("irEng").value.trim();
      var b={ name:$("irName").value.trim(), action:$("irAction").value, match_type:$("irType").value, pattern:$("irPattern").value.trim(), reason:$("irReason").value.trim(), enabled:$("irEn").checked };
      if(prio!=="") b.priority=parseInt(prio,10);
      if(eng!=="") b.engagement_id=parseInt(eng,10);
      if(!b.name||!b.pattern){ toast("Missing fields","name and pattern are required","med"); return; }
      var id=editing;
      $("irSave").disabled=true;
      (id?send("PUT","/api/intercept-rules/"+encodeURIComponent(id),b):send("POST","/api/intercept-rules",b))
        .then(function(){ toast(id?"Rule saved":"Rule added","","info"); resetForm(); loadRules(); })
        .catch(function(e){ toast("Save failed", e.message||String(e), "crit"); })
        .then(function(){ $("irSave").disabled=false; });
    };
    $("irTest").onclick=function(){
      var line=$("irLine").value.trim(), eng=$("irTestEng").value.trim();
      if(!line){ toast("Nothing to test","enter a command line","med"); return; }
      var b={ line:line }; if(eng!=="") b.engagement_id=parseInt(eng,10);
      send("POST","/api/intercept-rules/test",b).then(function(v){
        var text=v.rule?esc(v.reason)+' <span class="t-faint">(rule #'+esc(v.rule.id)+')</span>'
          :v.error?'<span class="st-fail">'+esc(v.reason)+'</span>'
          :v.reason?'no rule matched: '+esc(v.reason)
          :'no rule matched, so it runs; the engagement\'s own approval clauses still apply';
        $("irResult").innerHTML='<div class="form"><span class="chip '+esc(v.action)+'">'+esc(v.action)+'</span><span class="hint">'+text+'</span></div>';
      }).catch(function(e){ toast("Test failed", e.message||String(e), "crit"); });
    };
    $("irLine").onkeydown=function(e){ if(e.key==="Enter") $("irTest").click(); };
    $("irTable").onclick=function(e){
      if(!e.target.closest) return;
      var btn=e.target.closest("[data-editrule],[data-togglerule],[data-delrule]"); if(!btn) return;
      var id=btn.getAttribute("data-editrule")||btn.getAttribute("data-togglerule")||btn.getAttribute("data-delrule");
      var r=rules.filter(function(x){ return String(x.id)===id; })[0]; if(!r) return;
      if(btn.hasAttribute("data-delrule")){
        if(!confirm('Delete rule "'+r.name+'"?'+(r.built_in?' It is a built-in default and will not come back.':''))) return;
        send("DELETE","/api/intercept-rules/"+encodeURIComponent(id)).then(function(){ toast("Rule deleted","","med"); if(editing===id) resetForm(); loadRules(); }).catch(function(err){ toast("Delete failed",err.message||String(err),"crit"); });
      } else if(btn.hasAttribute("data-togglerule")){
        send("PUT","/api/intercept-rules/"+encodeURIComponent(id),ruleBody(r,!r.enabled)).then(function(){ toast(r.enabled?"Rule disabled":"Rule enabled","","info"); loadRules(); }).catch(function(err){ toast("Update failed",err.message||String(err),"crit"); });
      } else {
        editing=id; $("irFormTitle").textContent="Edit rule #"+id; $("irSave").textContent="Save"; $("irCancel").style.display="";
        $("irName").value=r.name; $("irAction").value=r.action; $("irType").value=r.match_type; $("irPattern").value=r.pattern;
        $("irPrio").value=r.priority; $("irEng").value=r.engagement_id||""; $("irReason").value=r.reason||""; $("irEn").checked=!!r.enabled;
        $("irType").onchange(); window.scrollTo(0,0); $("irName").focus();
      }
    };
    function loadRules(){
      api("/api/intercept-rules").then(function(d){
        rules=d.items||[];
        $("irState").innerHTML=d.enforced?'':panel('Rules are off','','<div class="empty">Intercept rules need Postgres. Configure DATABASE_DSN; until then no rule is enforced.</div>');
        var fb=d.fallback==="ask"?"commands no rule decides: all ask":"commands no rule decides: high-risk ones ask";
        $("irTable").innerHTML=panel('Rules','<span>'+rules.length+'</span> · <span>'+esc(fb)+'</span>',
          '<table><thead><tr><th>Priority</th><th>Action</th><th>Name</th><th>Match</th><th>Applies to</th><th>Status</th><th></th></tr></thead><tbody>'+
          (rules.length?rules.map(function(r){
            return '<tr'+(r.enabled?'':' class="t-faint"')+'><td class="t-id">'+esc(r.priority)+'</td><td><span class="chip '+esc(r.action)+'">'+esc(r.action)+'</span></td>'+
              '<td>'+esc(r.name)+(r.built_in?' <span class="chip">built-in</span>':'')+(r.reason?'<div class="t-faint">'+esc(r.reason)+'</div>':'')+'</td>'+
              '<td><span class="t-dim">'+esc(r.match_type)+'</span> <span class="mono" style="word-break:break-all">'+esc(r.pattern)+'</span></td>'+
              '<td class="t-dim">'+(r.engagement_id?'<a data-go="/engagements/'+esc(r.engagement_id)+'">#'+esc(r.engagement_id)+'</a>':'all engagements')+'</td>'+
              '<td>'+(r.enabled?'<span class="chip enabled">enabled</span>':'<span class="chip">disabled</span>')+'</td>'+
              '<td style="white-space:nowrap"><button class="btn" data-editrule="'+esc(r.id)+'">Edit</button> <button class="btn" data-togglerule="'+esc(r.id)+'">'+(r.enabled?'Disable':'Enable')+'</button> <button class="btn danger" data-delrule="'+esc(r.id)+'">Delete</button></td></tr>';
          }).join(""):'<tr><td colspan="7" class="empty">No rules: every command follows the fallback.</td></tr>')+
          '</tbody></table>');
      }).catch(fail);
    }
    loadRules();
  }

