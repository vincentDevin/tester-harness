  // ---------- Activity ----------
  function viewActivity(){
    setCrumb("<b>Activity</b>");
    var meta='<span class="chip tool_call">streaming</span> '+
      '<a class="btn" id="expNd" title="Download the full activity log as NDJSON">Export NDJSON</a> '+
      '<a class="btn" id="expCsv" title="Download the full activity log as CSV">Export CSV</a>';
    view().innerHTML=panel('Live activity', meta, '<div class="feed" id="feed"></div>');
    renderFeed($("feed"));
    // Fetch with the bearer header, then save the blob — a plain navigation could
    // not attach the Authorization header the /api/ tree requires.
    function exp(fmt){
      fetch("/api/activity/export?format="+fmt,{headers:headers()}).then(function(r){
        if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
        if(!r.ok) throw new Error("http "+r.status);
        return r.blob();
      }).then(function(b){
        var url=URL.createObjectURL(b), a=document.createElement("a");
        a.href=url; a.download="activity."+(fmt==="csv"?"csv":"ndjson"); document.body.appendChild(a); a.click();
        setTimeout(function(){ URL.revokeObjectURL(url); a.remove(); },1000);
      }).catch(function(e){ toast("Export failed", e.message||String(e), "crit"); });
    }
    $("expNd").onclick=function(e){ e.preventDefault(); exp("ndjson"); };
    $("expCsv").onclick=function(e){ e.preventDefault(); exp("csv"); };
  }

