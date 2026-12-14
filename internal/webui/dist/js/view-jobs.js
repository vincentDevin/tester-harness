  // ---------- Jobs ----------
  function viewJobs(id){
    if(!id){
      setCrumb("<b>Jobs</b>"); loading();
      api("/api/jobs").then(function(d){
        var items=d.items||[];
        view().innerHTML=panel('Scheduled jobs','<span>'+items.length+'</span>',
          '<table><thead><tr><th>ID</th><th>Name</th><th>Kind</th><th>Cron</th><th>Enabled</th><th>Last run</th><th>Next run</th></tr></thead><tbody>'+
          (items.length?items.map(function(j){ return '<tr class="clk" data-go="/jobs/'+esc(j.id)+'"><td class="t-id">#'+esc(j.id)+'</td><td>'+esc(j.name||"")+'</td><td><span class="chip">'+esc(j.kind||"")+'</span></td><td class="sev">'+esc(j.cron||"")+'</td><td>'+(j.enabled?'<span class="st-ok">yes</span>':'<span class="t-faint">no</span>')+'</td><td class="t-faint">'+esc(j.last_run_at?fmtDate(j.last_run_at):"—")+'</td><td class="t-faint">'+esc(j.next_run_at?fmtDate(j.next_run_at):"—")+'</td></tr>'; }).join(""):'<tr><td colspan="7" class="empty">No scheduled jobs. Create one with the <b>schedule_*</b> MCP tools.</td></tr>')+
          '</tbody></table>');
      }).catch(fail);
      return;
    }
    setCrumb('<a data-go="/jobs">Jobs</a> / <b>#'+esc(id)+' runs</b>'); loading();
    api("/api/jobs/"+id+"/runs").then(function(d){
      var items=d.items||[];
      view().innerHTML=panel('Runs — job #'+esc(id),'<span>'+items.length+'</span>',
        '<table><thead><tr><th>Run</th><th>Status</th><th>Started</th><th>Finished</th><th>Summary</th></tr></thead><tbody>'+
        (items.length?items.map(function(x){ return '<tr><td class="t-id">#'+esc(x.id)+'</td><td><span class="chip '+esc(x.status)+'">'+esc(x.status)+'</span></td><td class="t-faint">'+esc(fmtDate(x.started_at))+'</td><td class="t-faint">'+esc(x.finished_at?fmtDate(x.finished_at):"—")+'</td><td class="t-dim">'+esc(x.summary||"")+'</td></tr>'; }).join(""):'<tr><td colspan="5" class="empty">No runs recorded for this job yet.</td></tr>')+
        '</tbody></table>');
    }).catch(fail);
  }

