  // ---------- Benchmarks ----------
  // A benchmark card is a panel of per-gate numbers with denominators, never
  // one opaque score; the adoption chip is the held-out gate the loop reads.
  function viewBenchmarks(){
    setCrumb("<b>Benchmarks</b>"); loading();
    Promise.all([
      api("/api/benchmarks/targets").catch(function(e){ return {targets:[], error:e.message}; }),
      api("/api/benchmarks/runs?limit=50").catch(function(e){ return {runs:[], error:e.message}; })
    ]).then(function(r){
      var targets=r[0].targets||[], runs=r[1].runs||[];
      var trows=targets.map(function(t){
        var arch=Object.keys(t.archetypes||{}).sort().join(", ");
        return '<tr><td class="t-id">'+esc(t.name)+'</td><td>'+esc(t.service||"")+'</td><td><span class="chip">'+esc(t.partition)+'</span></td>'+
          '<td class="t-dim">'+esc(t.tier)+'</td><td class="t-dim mono">'+esc(arch)+'</td><td class="t-dim">'+esc((t.techniques||[]).join(", "))+'</td></tr>';
      }).join("");
      var rrows=runs.map(function(x){
        var c=x.card||{};
        return '<tr class="clk" data-go="/benchmarks/'+esc(x.id)+'"><td class="t-id">#'+esc(x.id)+'</td><td>'+esc(c.target||"")+'</td>'+
          '<td><span class="chip">'+esc(c.partition||"")+'</span></td><td class="t-dim">'+esc(c.archetype||"")+'</td>'+
          '<td class="t-dim">'+esc(c.mode||"")+'</td><td class="t-dim">v'+esc(c.methodology_version||0)+'</td>'+
          '<td class="t-faint">'+esc(fmtDate(x.created_at))+'</td></tr>';
      }).join("");
      view().innerHTML=
        (r[0].error?'<div class="panel"><div class="empty">Catalogue: '+esc(r[0].error)+'</div></div>':'')+
        panel('Benchmark targets','<span>'+targets.length+'</span>',
          '<div class="hint" style="padding:10px 16px">Held-out targets are quarantined from development; only they and a non-inferior held-out comparison may gate a methodology adoption.</div>'+
          '<table><thead><tr><th>Target</th><th>Service</th><th>Partition</th><th>Tier</th><th>Archetypes</th><th>ATT&CK</th></tr></thead><tbody>'+
          (targets.length?trows:'<tr><td colspan="6" class="empty">No benchmark targets in the catalogue directory.</td></tr>')+'</tbody></table>')+
        panel('Score cards','<span>'+runs.length+'</span>',
          '<table><thead><tr><th>Run</th><th>Target</th><th>Partition</th><th>Archetype</th><th>Mode</th><th>Methodology</th><th>When</th></tr></thead><tbody>'+
          (runs.length?rrows:'<tr><td colspan="7" class="empty">No score cards yet. A scripted run is recorded with <span class="mono">harness-bench run</span>; a live run with <span class="mono">score</span>.</td></tr>')+'</tbody></table>')+
        benchComparePanel();
      wireBenchCompare();
    }).catch(fail);
  }

  // benchComparePanel compares two stored cards by id.
  function benchComparePanel(){
    return panel('Compare two cards','',
      '<div class="form" style="padding:10px 16px"><input class="f" id="bcmpA" placeholder="baseline run id" style="width:150px"/>'+
      '<input class="f" id="bcmpB" placeholder="candidate run id" style="width:150px"/>'+
      '<button class="btn" id="bcmpGo">Compare</button></div><div id="bcmpOut"></div>');
  }

  function wireBenchCompare(){
    var go=$("bcmpGo"); if(!go) return;
    go.onclick=function(){
      var a=parseInt($("bcmpA").value,10), b=parseInt($("bcmpB").value,10);
      if(!a||!b){ toast("Missing ids","a baseline and a candidate run id are required","med"); return; }
      send("POST","/api/benchmarks/compare",{baseline_id:a, candidate_id:b}).then(function(c){
        $("bcmpOut").innerHTML=panel('Deltas',
          '<span class="chip '+(c.non_inferior?"enabled":"deny")+'">'+(c.non_inferior?"non-inferior":"worse")+'</span>',
          '<table><thead><tr><th>Metric</th><th>Baseline</th><th>Candidate</th><th>Difference</th><th>Verdict</th></tr></thead><tbody>'+
          (c.deltas||[]).map(function(d){
            var v=d.worse?'<span class="chip deny">worse</span>':(d.improved?'<span class="chip enabled">improved</span>':'<span class="t-faint">equal</span>');
            var den=function(m){ return m.denominator? (m.numerator+"/"+m.denominator) : (m.applicable?"":"n/a"); };
            return '<tr><td class="mono">'+esc(d.key)+'</td><td class="t-dim">'+esc(den(d.baseline))+'</td><td class="t-dim">'+esc(den(d.candidate))+'</td>'+
              '<td class="mono">'+esc(d.difference.toFixed(3))+'</td><td>'+v+'</td></tr>';
          }).join("")+'</tbody></table>');
      }).catch(function(e){ toast("Not compared", e.message, "crit"); });
    };
  }

  // viewBenchmark shows one card: every metric with its denominator and the
  // adoption verdict the loop's gate would give it.
  function viewBenchmark(id){
    setCrumb('<a data-go="/benchmarks">Benchmarks</a> / <b>#'+esc(id)+'</b>'); loading();
    Promise.all([
      api("/api/benchmarks/runs/"+id),
      api("/api/benchmarks/runs/"+id+"/adoption").catch(function(e){ return {eligible:false, reason:e.message}; })
    ]).then(function(r){
      var run=r[0]||{}, c=run.card||{}, ad=r[1]||{};
      var count=(c.metrics||[]).length;
      var metrics=(c.metrics||[]).map(function(m){
        var state=m.applicable?'<span class="chip">'+esc(m.numerator)+' / '+esc(m.denominator)+'</span>':'<span class="chip planned">not applicable</span>';
        return '<tr><td class="mono">'+esc(m.key)+'</td><td>'+state+'</td><td class="mono">'+esc((m.value||0).toFixed(3))+'</td><td class="t-dim">'+esc(m.detail||"")+'</td></tr>';
      }).join("");
      view().innerHTML=
        panel('Score card #'+esc(id)+' — '+esc(c.target||""),
          '<span class="chip '+(ad.eligible?"enabled":"deny")+'">'+(ad.eligible?"adoption evidence":"not adoption evidence")+'</span>',
          '<div class="kv">'+
          '<div class="k">Archetype</div><div class="v">'+esc(c.archetype||"")+'</div>'+
          '<div class="k">Partition</div><div class="v"><span class="chip">'+esc(c.partition||"")+'</span></div>'+
          '<div class="k">Mode</div><div class="v">'+esc(c.mode||"")+'</div>'+
          '<div class="k">Target version</div><div class="v mono">'+esc(c.target_version||"—")+'</div>'+
          '<div class="k">Seed / budget</div><div class="v mono">'+esc(c.seed||0)+' · '+(c.budget?esc(c.budget.max_tool_calls)+' calls / '+esc(c.budget.max_seconds)+'s':"—")+'</div>'+
          '<div class="k">Methodology</div><div class="v">v'+esc(c.methodology_version||0)+'</div>'+
          '<div class="k">Scorer</div><div class="v mono">'+esc(c.scorer_version||"")+'</div>'+
          '<div class="k">Engagement</div><div class="v mono">'+(c.engagement_id?'<a data-go="/engagements/'+esc(c.engagement_id)+'">#'+esc(c.engagement_id)+'</a>':"—")+'</div>'+
          (ad.reason?'<div class="k">Why not</div><div class="v t-dim">'+esc(ad.reason)+'</div>':'')+'</div>')+
        panel('Metrics','<span>'+count+'</span>',
          '<table><thead><tr><th>Metric</th><th>Value</th><th>Ratio</th><th>Detail</th></tr></thead><tbody>'+(metrics||'<tr><td colspan="4" class="empty">No metrics on this card.</td></tr>')+'</tbody></table>')+
        panel('Matches','<span>'+(c.matches||[]).length+'</span>',
          '<table><thead><tr><th>Ground truth</th><th>Finding</th><th>Matched</th></tr></thead><tbody>'+
          ((c.matches||[]).length?c.matches.map(function(m){
            return '<tr><td class="mono">'+esc(m.ground_truth)+'</td><td class="t-id">'+(m.finding_id?'#'+esc(m.finding_id):"—")+'</td><td>'+(m.matched?'<span class="chip enabled">yes</span>':'<span class="chip deny">no</span>')+'</td></tr>';
          }).join(""):'<tr><td colspan="3" class="empty">This target ships no ground-truth findings (the hardened twin).</td></tr>')+'</tbody></table>');
    }).catch(fail);
  }
