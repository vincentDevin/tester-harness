  // ---------- Overview ----------
  var SEV_COLORS = { critical:"var(--crit)", high:"var(--high)", medium:"var(--med)", low:"var(--low)", info:"var(--nfo)" };
  function viewDashboard(){
    setCrumb("<b>Overview</b>");
    view().innerHTML =
      '<div class="hero">'+
        '<div class="readout">'+
          '<div class="lbl">Live throughput</div>'+
          '<div class="big" id="h_cpm">—</div><div class="unit">tool calls / min · trailing 60s</div>'+
          '<div class="sub">'+
            '<div class="s"><div class="v mono" id="h_calls">—</div><div class="k">calls today</div></div>'+
            '<div class="s"><div class="v mono" id="h_success">—</div><div class="k">success</div></div>'+
            '<div class="s"><div class="v mono" id="h_conns">—</div><div class="k">clients</div></div>'+
          '</div>'+
        '</div>'+
        '<div class="trace"><div class="cap"><span class="dot" id="h_dot"></span> Tool-call signal</div><div class="spark-wrap" id="h_spark"></div></div>'+
      '</div>'+
      '<div class="stats">'+
        stat("s_findings","Findings today","rose")+
        stat("s_failed","Failed calls today","warn")+
        stat("s_conns","MCP connections","azure")+
        stat("s_types","Event types seen","")+
      '</div>'+
      '<div class="cols">'+
        panel('Engagements','<span id="engCount"></span>','<table><thead><tr><th>ID</th><th>Name</th><th>Target</th><th>Status</th></tr></thead><tbody id="engBody"><tr><td colspan="4" class="empty">Loading…</td></tr></tbody></table>')+
        panel('Live activity','<span class="chip tool_call">streaming</span>','<div class="feed cap" id="feed"></div>')+
      '</div>';
    renderFeed($("feed"));
    api("/api/analytics/summary").then(function(d){
      var s=d.summary||{};
      $("h_cpm").textContent = s.calls_per_min==null?"—":s.calls_per_min;
      $("h_calls").textContent = num(s.tool_calls_today);
      $("h_success").textContent = s.success_rate_pct==null?"—":Math.round(s.success_rate_pct)+"%";
      $("h_conns").textContent = num(d.mcp_connections);
      $("h_dot").className = "dot on";
      $("h_spark").innerHTML = sparkline(s.tool_calls_series, 300, 120);
      setStat("s_findings", num(s.findings_today), "recorded today");
      setStat("s_failed", num(s.tool_calls_failed_today), (s.tool_calls_today?Math.round(100*int(s.tool_calls_failed_today)/int(s.tool_calls_today))+"% of calls":"none today"));
      setStat("s_conns", num(d.mcp_connections), "inbound clients");
      var types=d.activity_by_type||{}; var tk=Object.keys(types);
      setStat("s_types", tk.length||0, tk.length?tk.slice(0,3).join(" · "):"no activity yet");
    }).catch(function(){ $("h_dot").className="dot"; });
    api("/api/engagements?limit=7").then(function(d){
      var items=d.items||[]; $("engCount").textContent=(d.total||items.length)+" total";
      $("engBody").innerHTML = items.length ? items.map(engRow).join("") : '<tr><td colspan="4" class="empty">No engagements yet. Start one with the <b>start_engagement</b> MCP tool.</td></tr>';
    }).catch(function(){ $("engBody").innerHTML='<tr><td colspan="4" class="empty">Could not load engagements.</td></tr>'; });
  }
  function stat(id,label,edge){ return '<div class="stat"><div class="edge '+esc(edge)+'"></div><div class="k">'+esc(label)+'</div><div class="v" id="'+id+'">—</div><div class="d" id="'+id+'_d">&nbsp;</div></div>'; }
  function setStat(id,v,d){ $(id).textContent=v; if($(id+"_d")) $(id+"_d").textContent=d; }
  function engRow(e){ var st=esc(e.status||""); return '<tr class="clk" data-go="/engagements/'+esc(e.id)+'"><td class="t-id">#'+esc(e.id)+'</td><td>'+esc(e.name||"")+'</td><td class="t-dim">'+esc(e.target_name||e.target||"")+'</td><td><span class="chip '+st+'">'+st+'</span>'+heldChip(e)+'</td></tr>'; }

