  // ---------- assets ----------
  // The engagement's asset graph, read from the harness: each host with its
  // services and the findings and attempts whose targets name them, the
  // names that point at it, then what no host accounts for. Every label comes
  // from a target and is shown as text.
  var GRAPH_KINDS={subdomain:true, url:true};
  function count(n, one, many){ return n+" "+(n===1?one:many); }

  // loadEngAssets draws the Assets panel; other is the OSINT the graph does
  // not hold (emails, ASNs and the like), listed as found.
  function loadEngAssets(id, other){
    var el=$("engAssets"); if(!el) return;
    api("/api/engagements/"+id+"/asset-graph").then(function(g){ el.innerHTML=assetsHTML(g, other||[]); })
      .catch(function(e){
        var msg=String(e&&e.message||e)==="http 503"?"The asset graph is unavailable here (it needs Postgres).":"Could not load: "+(e&&e.message||e);
        el.innerHTML=panel('Assets','','<div class="empty">'+esc(msg)+'</div>');
      });
  }

  function assetsHTML(g, other){
    var nodes={}, into={}, from={};
    (g.nodes||[]).forEach(function(n){ nodes[n.id]=n; });
    (g.edges||[]).forEach(function(e){ (into[e.to]=into[e.to]||[]).push(e); (from[e.from]=from[e.from]||[]).push(e); });
    // pointing are the nodes of the kinds whose edges point at id.
    function pointing(id, kinds){
      return (into[id]||[]).map(function(e){ return nodes[e.from]; }).filter(function(n){ return n && kinds.indexOf(n.kind)>=0; });
    }
    var all=g.nodes||[], hosts=all.filter(function(n){ return n.kind==="host"; });
    var loose=all.filter(function(n){ return n.unattached; });
    var services=all.filter(function(n){ return n.kind==="service"; }).length;
    var extra=other.filter(function(a){ return !GRAPH_KINDS[a.kind]; });
    if(!all.length&&!extra.length){
      return panel('Assets','<span>0</span>','<div class="empty">No assets yet. Run <b>discovery_sweep</b> and <b>osint_sweep</b> against the engagement\'s scope; '+
        'findings and attempts attach to the hosts their targets name.</div>');
    }
    var meta=count(hosts.length,"host","hosts")+' · '+count(services,"service","services")+(loose.length?' · '+loose.length+' not tied to a host':'');
    var body=hosts.map(function(h){ return hostHTML(h, pointing, from, nodes); }).join("");
    if(!hosts.length) body+='<div class="empty">Discovery recorded no hosts.</div>';
    var domains=all.filter(function(n){ return n.kind==="domain"; });
    if(domains.length){
      body+='<div class="asset-sub"><span class="hint">Scope domains</span> '+domains.map(function(d){
        return '<span class="mono">'+esc(d.label)+'</span> <span class="t-faint">('+count(pointing(d.id,["subdomain"]).length,"subdomain","subdomains")+')</span>';
      }).join(" · ")+'</div>';
    }
    if(loose.length){
      body+='<div class="asset-sub" id="engAssetsLoose"><span class="hint">Not tied to a host</span>'+
        '<div class="t-dim" style="margin:2px 0 6px">No host discovery found carries these names or the targets these were recorded against.</div>'+
        loose.map(function(n){ return '<div>'+nodeHTML(n, from, nodes)+'</div>'; }).join("")+'</div>';
    }
    if(extra.length){
      body+='<div class="asset-sub"><span class="hint">Other OSINT</span>'+extra.map(function(a){
        return '<div><span class="chip">'+esc(a.kind||"")+'</span> <span class="mono">'+esc(a.value||"")+'</span> <span class="t-faint">'+esc(a.source||"")+'</span></div>';
      }).join("")+'</div>';
    }
    return panel('Assets','<span>'+esc(meta)+'</span>', body);
  }

  function hostHTML(h, pointing, from, nodes){
    var names=pointing(h.id,["subdomain","url"]);
    var rows=pointing(h.id,["service"]).map(function(s){
      return {what:'<span class="mono">'+esc(s.label)+'</span> '+esc([s.service,s.version].filter(Boolean).join(" ")), id:s.id};
    });
    rows.push({what:'<span class="t-dim">the host itself</span>', id:h.id});
    var table=rows.map(function(r){
      var f=pointing(r.id,["finding"]), a=pointing(r.id,["attempt"]);
      if(r.id===h.id&&!f.length&&!a.length) return '';
      return '<tr><td>'+r.what+'</td><td>'+(f.map(function(n){ return nodeHTML(n, from, nodes); }).join("<br>")||'<span class="t-faint">—</span>')+'</td>'+
        '<td>'+(a.map(function(n){ return nodeHTML(n, from, nodes); }).join("<br>")||'<span class="t-faint">—</span>')+'</td></tr>';
    }).join("");
    return '<div class="asset-host" data-node="'+esc(h.id)+'">'+
      '<div class="asset-head"><b class="mono">'+esc(h.label)+'</b>'+(h.hostname&&h.address?' <span class="t-dim mono">'+esc(h.address)+'</span>':'')+
        (h.criticality?' <span class="chip">'+esc(h.criticality.replace("_"," "))+'</span>':'')+
        (names.length?' <span class="t-faint">· '+names.map(function(n){ return '<span class="mono">'+esc(n.label)+'</span>'; }).join(", ")+'</span>':'')+'</div>'+
      (table?'<table><thead><tr><th>Service</th><th>Findings</th><th>Attempts</th></tr></thead><tbody>'+table+'</tbody></table>'
        :'<div class="empty">No services were found on it, and no finding or attempt names it.</div>')+'</div>';
  }

  // nodeHTML is a finding (linked, with the attempts that follow from it) or
  // an attempt, as text.
  function nodeHTML(n, from, nodes){
    var key=n.id.slice(n.kind.length+1);
    if(n.kind==="finding"){
      var tried=Object.keys(from).filter(function(k){ return (from[k]||[]).some(function(e){ return e.to===n.id&&e.rule==="finding_id"; }); }).map(function(k){ return nodes[k]; });
      var proven=tried.some(function(a){ return a&&a.proven; });
      return '<a data-go="/findings/'+esc(key)+'"><span class="sev '+esc((n.severity||"").toLowerCase())+'">'+esc(n.severity||"")+'</span> #'+esc(key)+' '+esc(n.label)+'</a>'+
        (tried.length?' <span class="t-faint">'+count(tried.length,"attempt","attempts")+'</span>':'')+(proven?' <span class="chip enabled">proven</span>':'');
    }
    if(n.kind==="attempt"){
      return '<span class="mono">'+esc(n.label)+'</span> <span class="chip">'+esc(n.outcome||"")+'</span>'+(n.proven?' <span class="chip enabled">proven</span>':'');
    }
    return '<span class="chip">'+esc(n.kind)+'</span> <span class="mono">'+esc(n.label)+'</span>';
  }
