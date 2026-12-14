  // ---------- security events (shared buffer) ----------
  var SEC_SEV = { anomaly_detected:"crit", scope_violation:"high", tool_acl_violation:"med", auth_failed:"med" };
  var secEvents = [];
  // A refused call is reported as scope_violation; its rule says why.
  var REFUSAL_LABEL = { out_of_scope:"Out-of-scope", deny_target:"Excluded target", forbidden_tool:"Forbidden tool",
    time_window:"Outside the test window", rate_limit:"Rate limit", unsafe_shell:"Unverifiable shell", target_pin:"Other target",
    no_engagement:"No engagement", roe_unsigned:"RoE not signed", intercept_deny:"Denied by rule",
    intercept_unavailable:"Rules unavailable", egress_denied:"Egress denied" };
  function secTitle(t){ return ({auth_failed:"Auth failure", tool_acl_violation:"Tool blocked", scope_violation:"Scope violation", anomaly_detected:"Anomaly detected"})[t]||t; }
  function secLabel(ev){
    var t=ev.type||"", p=ev.payload||{};
    if(t==="auth_failed") return "Rejected credential"+(p.reason?" — "+p.reason:"")+(p.remote_addr?" ("+p.remote_addr+")":"");
    if(t==="tool_acl_violation") return "Blocked by role ACL — "+(ev.tool_name||p.tool_name||p.tool||"tool");
    if(t==="scope_violation") return (REFUSAL_LABEL[p.rule]||("Refused ("+(p.rule||"policy")+")"))+" — "+(ev.tool_name||p.tool_name||"tool");
    if(t==="anomaly_detected") return (p.kind||p.reason||ev.title||"rate/scope anomaly");
    return ev.title||t;
  }
  function pushSec(ev){
    if(ev.id){ for(var i=0;i<secEvents.length;i++){ if(secEvents[i].id===ev.id){ secEvents[i]=ev; var s0=$("secfeed"); if(s0) renderSecFeed(s0); return; } } }
    secEvents.unshift(ev); if(secEvents.length>200) secEvents.pop();
    var s=$("secfeed"); if(s) renderSecFeed(s);
  }
  function renderSecFeed(f){
    if(!secEvents.length){ f.innerHTML='<div class="empty">No security events. Auth failures, role-ACL blocks, scope violations and anomalies surface here live.</div>'; return; }
    keyedRows(f, secEvents, evKey, function(ev){
      var lane = ev.type==="anomaly_detected"||ev.type==="auth_failed"?"anomaly":"scope";
      return '<div class="ev"><span class="lane '+lane+'"></span>'+
        '<span class="t">'+esc(fmtTime(ev.created_at||Date.now()))+'</span>'+
        '<span class="msg"><span class="nm">'+esc(secTitle(ev.type))+'</span> <span class="st">·</span> '+esc(secLabel(ev))+'</span>'+
        '<span class="src">'+esc(ev.source||"system")+'</span></div>';
    });
  }
  function view(){ return $("view"); }
  function loading(){ view().innerHTML = '<div class="panel"><div class="empty">Loading…</div></div>'; }
  function fail(e){ view().innerHTML = '<div class="panel"><div class="empty">Could not load this view: '+esc(e&&e.message||e)+'. Check the harness is up and your token is valid.</div></div>'; }
  function panel(title, meta, body){ return '<div class="panel"><div class="phead"><h2>'+title+'</h2>'+(meta?'<div class="meta">'+meta+'</div>':'')+'</div>'+body+'</div>'; }

  // inline-SVG sparkline from an int series (the dashboard "signal" hero).
  function sparkline(series, w, h){
    series = (series||[]).map(function(x){return +x||0;});
    if(series.length < 2){ return '<svg viewBox="0 0 '+w+' '+h+'" preserveAspectRatio="none"><line x1="0" y1="'+(h-1)+'" x2="'+w+'" y2="'+(h-1)+'" stroke="var(--line)" stroke-width="1"/></svg>'; }
    var max=Math.max.apply(null,series), min=Math.min.apply(null,series);
    var rng=(max-min)||1, n=series.length, pad=3;
    var pts=series.map(function(v,i){ var x=(i/(n-1))*(w); var y=pad+(1-(v-min)/rng)*(h-2*pad); return [x,y]; });
    var line=pts.map(function(p,i){return (i?"L":"M")+p[0].toFixed(1)+" "+p[1].toFixed(1);}).join(" ");
    var area=line+" L"+w+" "+h+" L0 "+h+" Z";
    return '<svg viewBox="0 0 '+w+' '+h+'" preserveAspectRatio="none">'+
      '<defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--signal)" stop-opacity=".32"/><stop offset="1" stop-color="var(--signal)" stop-opacity="0"/></linearGradient></defs>'+
      '<path d="'+area+'" fill="url(#sg)"/>'+
      '<path d="'+line+'" fill="none" stroke="var(--signal)" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>'+
      '<circle cx="'+pts[n-1][0].toFixed(1)+'" cy="'+pts[n-1][1].toFixed(1)+'" r="2.6" fill="var(--signal)"/></svg>';
  }

